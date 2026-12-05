# CI-only: redef the object-store contract so the MinIO path assertion proves
# http.log honors configurable bucket/prefix values.
redef body_store_bucket = "nsmbit-test-bucket";
redef body_store_prefix = "test/prefix/";
