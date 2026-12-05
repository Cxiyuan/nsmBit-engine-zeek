# CI-only: disable raw sensitive HTTP capture while keeping the rest of the
# nsmbit policy (Phase 1 enrichment, file hashes and entropy) unchanged.
redef capture_sensitive_http = F;
