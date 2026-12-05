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
	# Pre-populate email_dest on purpose. The nsmbit policy deletes the
	# ACTION_EMAIL action, which alone would make this a no-op. The pre-set
	# address is still delivered by the priority -5 send hook unless the
	# nsmbit priority -4 hook clears it first.
	NOTICE([$note=NSMBit_Notice_Test,
	        $msg="nsmbit notice suppression test",
	        $email_dest=set("nsmbit-test@example.invalid")]);
	schedule 1sec { nsmbit_terminate() };
	}
