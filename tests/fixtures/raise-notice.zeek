# Synthetic notice used by ci.sh to prove that notices are produced under the
# stock Zeek policy and fully suppressed under the nsmbit policy.

redef enum Notice::Type += {
	NSMBit_Notice_Test,
};

event zeek_init()
	{
	NOTICE([$note=NSMBit_Notice_Test, $msg="nsmbit notice suppression test"]);
	}
