# Synthetic notice used by ci.sh to prove that notices are produced under the
# stock Zeek policy and fully suppressed under the nsmbit policy.

redef enum Notice::Type += {
	NSMBit_Notice_Test,
};

# Cover all three notice actions that the nsmbit policy suppresses.
redef Notice::alarmed_types += { NSMBit_Notice_Test };
redef Notice::emailed_types += { NSMBit_Notice_Test };

# Zeek only attempts notice email when it is not reading a trace file, so
# ci.sh runs a separate script-only invocation for the email control and
# suppression checks.
redef Notice::mail_dest = "nsmbit-test@example.invalid";
redef Notice::sendmail = "/fixtures/fake-sendmail";

# The script-only run has no pcap/interface while the site policy schedules
# periodic timers, so stop explicitly shortly after the notice is processed.
event nsmbit_terminate()
	{
	terminate();
	}

event zeek_init()
	{
	NOTICE([$note=NSMBit_Notice_Test, $msg="nsmbit notice suppression test"]);
	schedule 1sec { nsmbit_terminate() };
	}
