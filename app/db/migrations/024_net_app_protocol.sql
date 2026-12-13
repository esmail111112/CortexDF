-- =============================================================================
-- CortexDF -- Migration 024: application protocol per network connection
--
-- Net_Connections knew the transport (TCP / UDP / ICMP) but not what ran over
-- it, so there was no way to ask "show me the HTTPS" or "how much SMB was
-- there". Two columns, kept apart on purpose because they carry different
-- weight as evidence:
--
--   app_protocol        the label: HTTPS, TLS, HTTP, DNS, or a well-known
--                       service name (SSH, RDP, SMB, ...); NULL when neither
--                       rule below applies
--   app_protocol_basis  WHY the label was given:
--     OBSERVED  the protocol was actually parsed on this flow -- a TLS
--               ClientHello (HTTPS when the server port is 443 or the ALPN
--               offers HTTP), an HTTP request, or a DNS message
--     PORT      only a well-known port matched (app/core/well_known_ports.py);
--               a guess, shown as such -- anything can listen on port 22
--     NONE      classified, and neither applied (app_protocol stays NULL)
--   A NULL basis means "not classified yet": rows analysed by CortexDF 1.0.7
--   or earlier, or imported from such a bundle. They are classified from the
--   rows already stored the first time they are shown (no re-read of the
--   capture is needed).
--
-- Set by app/db/repositories/network_repository.classify_app_protocols after
-- every analysis run.
-- =============================================================================

ALTER TABLE Net_Connections ADD COLUMN app_protocol TEXT;
ALTER TABLE Net_Connections ADD COLUMN app_protocol_basis TEXT
    CHECK (app_protocol_basis IS NULL
           OR app_protocol_basis IN ('OBSERVED', 'PORT', 'NONE'));
