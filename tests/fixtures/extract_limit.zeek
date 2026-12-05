# CI-only: force FileExtract to cut files at 4KB so extracted_cutoff can be
# asserted without generating a huge body. The 8KB /form request body is the
# target in tests/check_body_limit.py.
redef FileExtract::default_limit = 4096;
