"""Case-level IOC browser (Stage 6).

Lists the deterministically-extracted IOCs for a case with drill-through to the
exact source rows that contributed each one (via ``ioc_sources``). Shares the
correlation :class:`FindingsSection` with the Timeline view.
"""

from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from app.core.case_manager import CaseManager
from app.core.common_artifacts import (
    CASE_COMMON_RATIO_THRESHOLD,
    LOCATION_NOTE,
    REASON_CASE,
    REASON_LOCATION,
    REASON_STATIC,
    case_common_phrase,
)
from app.core.ioc_extraction import IocType
from app.ui import theme
from app.ui.findings_section import FindingsSection
from app.ui.incomplete_notice import IncompleteAnalysisNotice
from app.ui.results_table import ResultsTable, RowTag, TAG_COMMON

_TYPE_LABEL = {
    IocType.IP_ADDRESS: "IP address",
    IocType.FILE_PATH: "File path",
    IocType.COMMAND_LINE: "Command line",
    IocType.DLL_NAME: "DLL name",
    IocType.REGISTRY_PERSISTENCE_VALUE: "Registry Run/RunOnce",
    IocType.DOMAIN: "Domain",
}
_LABEL_TYPE = {v: k for k, v in _TYPE_LABEL.items()}

# What the tag on a demoted row says. One label PER MECHANISM, joined rather
# than merged: an investigator must be able to see which of the three hid a row,
# and "ordinary install location" means something quite different from "loaded
# by most processes". None of them says the artifact is benign, so all reuse the
# NEUTRAL recognition tag (the "known service port" precedent), never a severity
# colour.
_REASON_LABEL = {
    REASON_STATIC: "Known system file",
    REASON_CASE: "Common in this case",
    REASON_LOCATION: "Ordinary install location",
}
_REASON_JOIN = "  ·  "


def _demotion_phrase(breakdown: dict) -> str:
    """One count per mechanism. They overlap (a row can be demoted by more than
    one), so they are listed rather than summed."""
    parts = []
    if breakdown.get("static"):
        parts.append(f"{breakdown['static']:,} known system files")
    if breakdown.get("case"):
        parts.append(f"{breakdown['case']:,} common in this case")
    if breakdown.get("location"):
        parts.append(f"{breakdown['location']:,} in a standard install location")
    # the buckets overlap on purpose: a row demoted by two mechanisms is
    # counted under both, and its row tag names both
    return ", ".join(parts) or "no reason recorded"


class IocPanel(QWidget):
    def __init__(self, manager: CaseManager, case_id=None, parent=None) -> None:
        super().__init__(parent)
        self._manager = manager
        self._case_id = case_id

        self._status = QLabel()
        self._status.setWordWrap(True)

        self._findings_section = FindingsSection(
            empty_text="Build the timeline (Timeline tab) to extract IOCs."
        )

        # rows displayed this page, so the tag callback and the drill-through
        # can reach the group behind a row without re-querying
        self._groups_by_key: dict = {}
        self._table = ResultsTable(
            ["Type", "Value", "Sources", "First seen (UTC)", "Last seen (UTC)"],
            mono_cols=(1, 3, 4),
            placeholder="Filter by value…",
            tag=self._demotion_tag,
            tag_header="Demoted",
            pager=self._pager,
            page_size=200,
            sort_keys=("type", "value", "sources", "first_seen", "last_seen"),
        )
        self._table.add_choice("ioc_type", "Type", [
            (t, _TYPE_LABEL.get(t, t)) for t in IocType.ALL
        ])
        # Ubiquitous Windows system artifacts (ntdll.dll & co) are demoted out
        # of the default view -- a frequency judgement, not a verdict on them.
        # Nothing is deleted: this toggle brings them straight back. It lives on
        # its own row: in the filter bar its label set the panel's minimum width.
        self._show_common = QCheckBox("Show common system artifacts")
        self._show_common.setToolTip(
            "Three mechanisms keep artifacts out of the default view:\n"
            "\u2022 Known system file \u2014 named on a static reference list of "
            "modules that load in virtually every Windows process.\n"
            "\u2022 Common in this case \u2014 measured in at least "
            f"{CASE_COMMON_RATIO_THRESHOLD:.0%} of the processes enumerated "
            "in this case.\n"
            "\u2022 Ordinary install location \u2014 the file sits under a "
            "standard Windows or Program Files directory.\n\n"
            "The first two describe how often something appears; the third "
            "describes only WHERE it is. None of them is a safety "
            "assessment, and malicious files can and do hide in standard "
            "directories. Every row is kept in the case, counted in the "
            "findings, and labelled with the reason it was demoted."
        )
        self._show_common.stateChanged.connect(lambda *_: self._table.reload())
        self._notice = IncompleteAnalysisNotice()
        self._table.table.itemDoubleClicked.connect(lambda *_: self._drill_selected())

        self._drill_btn = QPushButton("Show contributing rows")
        self._drill_btn.clicked.connect(self._drill_selected)
        self._table.table.itemSelectionChanged.connect(
            lambda: self._drill_btn.setEnabled(bool(self._table.table.selectedItems()))
        )
        self._drill_btn.setEnabled(False)

        right = QWidget()
        right.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.addWidget(self._notice)
        right_layout.addWidget(self._status)
        right_layout.addWidget(self._table, stretch=1)
        right_layout.addWidget(self._show_common)
        right_layout.addWidget(self._drill_btn)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(self._findings_section)
        split.addWidget(right)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([340, 820])
        self._findings_section.setMinimumWidth(260)

        layout = QVBoxLayout(self)
        layout.setSpacing(theme.SPACING.M)
        layout.addWidget(split, stretch=1)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self._reload()

    def set_case(self, case_id) -> None:
        self._case_id = case_id
        self._reload()

    def _reload(self) -> None:
        m, cid = self._manager, self._case_id
        if cid is None:
            self._status.setText("No case selected.")
            self._findings_section.set_findings([])
            self._table.reload()
            return
        self._notice.set_notice(m.unanalyzed_notice(cid))
        if not m.has_correlation(cid):
            self._status.setText("No IOCs yet — build the timeline first.")
        else:
            meaningful = m.ioc_count(cid, include_common=False)
            rows = m.ioc_group_count(cid, include_common=False)
            breakdown = m.ioc_demotion_breakdown(cid)
            common = breakdown["total"]
            self._show_common.setText(
                f"Show common system artifacts ({common:,})" if common
                else "Show common system artifacts")
            self._show_common.setEnabled(bool(common))
            multi = m.ioc_multi_source_count(cid)
            self._status.setText(
                f"{meaningful:,} unique IOCs"
                + (f" shown as {rows:,} rows (a module’s name and path are one row)"
                   if rows < meaningful else "")
                + (f"   ·   {multi} corroborated across ≥2 source types" if multi else "")
                + (f"   ·   {common:,} hidden: {_demotion_phrase(breakdown)} "
                   "(tick “Show common system artifacts” to include them)"
                   if common else "")
            )
        self._render_findings()
        self._table.reload()

    # -- data source for the paged table -------------------------
    def _pager(self, text: str, choices: dict, offset: int, limit: int, sort=None):
        cid = self._case_id
        self._groups_by_key = {}
        if cid is None:
            return [], 0
        ioc_type = choices.get("ioc_type") or None
        text = text or None
        # the pager fires once while ResultsTable is still being built
        toggle = getattr(self, "_show_common", None)
        include_common = bool(toggle and toggle.isChecked())
        groups = self._manager.ioc_page_groups(
            cid, ioc_type=ioc_type, text=text, offset=offset, limit=limit,
            include_common=include_common, sort=sort)
        total = self._manager.ioc_group_count(
            cid, ioc_type=ioc_type, text=text, include_common=include_common)
        cells = []
        for group in groups:
            # one row for the DLL name + file path of the same module, both
            # type tags shown; the two IOCs behind it stay separate rows in the
            # data and are both reachable from the drill-through / Pivot Search
            type_label = " + ".join(_TYPE_LABEL.get(t, t) for t in group.types)
            self._groups_by_key[(type_label, group.value)] = group
            cells.append((type_label, group.value, group.source_row_count,
                          group.first_seen or "", group.last_seen or ""))
        return cells, total

    def _demotion_tag(self, record) -> "RowTag | None":
        """Why this row is demoted -- shown on the row, never implied."""
        cells = record[0]
        group = self._groups_by_key.get((cells[0], cells[1]))
        if group is None or not group.is_demoted:
            return None
        reasons = group.demotion_reasons
        label = _REASON_JOIN.join(
            _REASON_LABEL.get(r, r) for r in reasons) or "Demoted"
        lines = []
        if REASON_STATIC in reasons:
            lines.append(
                "Known system file: named on the static reference list of "
                "modules that load in virtually every Windows process.")
        if REASON_CASE in reasons:
            lines.append(
                case_common_phrase(group.case_common_seen,
                                   group.case_common_total) + ".")
        if REASON_LOCATION in reasons:
            # verbatim, and never softened -- see common_artifacts.LOCATION_NOTE
            lines.append(LOCATION_NOTE)
        lines.append(
            "Held out of the default view for the reason(s) above. Nothing was "
            "deleted and nothing here says this artifact is benign.")
        return RowTag(label=label, kind=TAG_COMMON, tooltip="\n\n".join(lines))

    def _render_findings(self) -> None:
        if self._case_id is None:
            self._findings_section.set_findings([])
            return
        self._findings_section.set_findings(
            self._manager.correlation_findings(self._case_id)
        )

    # -- drill-through -----------------------------------------
    def _selected_ioc(self):
        items = self._table.table.selectedItems()
        if not items or self._case_id is None:
            return None
        row = items[0].row()
        off = self._table.col_offset          # the "Demoted" tag column
        type_label = self._table.table.item(row, off).text()
        value = self._table.table.item(row, off + 1).text()
        group = self._groups_by_key.get((type_label, value))
        if group is not None:
            return group.primary
        ioc_type = _LABEL_TYPE.get(type_label, type_label)
        return self._manager.ioc_by_value(self._case_id, ioc_type, value)

    def _selected_group(self):
        items = self._table.table.selectedItems()
        if not items:
            return None
        row = items[0].row()
        off = self._table.col_offset
        return self._groups_by_key.get((self._table.table.item(row, off).text(),
                                        self._table.table.item(row, off + 1).text()))

    def _drill_selected(self) -> None:
        ioc = self._selected_ioc()
        if ioc is None:
            return
        # a grouped row drills into every member's rows (deduped: the DLL name
        # and the path were extracted from the same rows), so grouping never
        # costs traceability
        group = self._selected_group()
        members = group.members if group is not None else [ioc]
        rows, seen = [], set()
        for member in members:
            for entry in self._manager.ioc_source_rows(member.ioc_id):
                key = (entry["source_table"], entry["source_row_id"])
                if key not in seen:
                    seen.add(key)
                    rows.append(entry)
        IocSourcesDialog(ioc, rows, self).exec()


class IocSourcesDialog(QDialog):
    def __init__(self, ioc, source_rows, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"IOC sources — {ioc.value}")
        self.setModal(True)
        theme.make_dialog_resizable(self, min_width=520, min_height=360)
        self.resize(760, 480)

        head = QLabel(
            f"<b>{ioc.ioc_type}</b>: {ioc.value}<br>"
            f"{ioc.source_count} contributing row(s) across "
            f"{len({e['source_table'] for e in source_rows})} table(s)"
        )
        head.setWordWrap(True)

        body = QPlainTextEdit()
        body.setReadOnly(True)
        body.setFont(theme.mono_font())
        chunks = []
        for entry in source_rows:
            row = entry["row"] or {}
            chunks.append(
                f"── {entry['source_table']} (row id {entry['source_row_id']}) ──\n"
                + json.dumps(row, indent=2, default=str)
            )
        body.setPlainText("\n\n".join(chunks) or "(source rows not found)")

        close = QPushButton("Close")
        close.clicked.connect(self.accept)

        layout = QVBoxLayout(self)
        layout.addWidget(head)
        layout.addWidget(body, stretch=1)
        layout.addWidget(close, alignment=Qt.AlignmentFlag.AlignRight)
