# CI-only: invalid object-store prefix (must end with "/"). Zeek must refuse to
# start rather than silently publishing paths the uploader cannot mirror.
redef body_store_prefix = "bodies";
