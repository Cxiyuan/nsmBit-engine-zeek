# CI-only Site::local_nets definition for the Phase 1 conn.log assertions.
#
# Zeek treats the IANA private/special-purpose ranges as local by default
# (Site::private_address_space_is_local). 192.0.2.0/24 is one of those ranges,
# so without the first redef both the TEST-NET client and server would be
# local and local_orig/local_resp would not be independently observable.
redef Site::private_address_space_is_local = F;
redef Site::local_nets += { 192.0.2.10/32 };
