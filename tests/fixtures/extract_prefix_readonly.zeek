# CI-only: point FileExtract at a read-only bind mount to exercise the
# write-failure path. The container logs a warning and no extracted file can be
# created; tests/check_body_failure.py verifies the failure is detectable.
redef FileExtract::prefix = "/readonly-extract/";
