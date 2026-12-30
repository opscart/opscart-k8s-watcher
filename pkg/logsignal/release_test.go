package logsignal

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What the boundary must not cost: the names and values an operator needs
// stay in a sentence that states a problem and concerns no credential.
func TestReleaseKeepsWhatDiagnosesAFailure(t *testing.T) {
	for _, tc := range []struct{ log, kept string }{
		{"ERROR cannot open tray harbour-tariffs", "harbour-tariffs"},
		{"ERROR lane-4 of zone eu-west-3 is closed", "lane-4 of zone eu-west-3"},
		{"ERROR certificate of rates.tax.svc:8443 has expired", "rates.tax.svc:8443"},
		{"ERROR cannot connect to 10.60.8.12:7700", "10.60.8.12:7700"},
		{"ERROR cannot read /etc/shaper/plan.yaml: line 23 is malformed", "/etc/shaper/plan.yaml: line 23"},
		{"ERROR CLINIC_CALENDAR_ID is not set", "CLINIC_CALENDAR_ID"},
		{"ERROR ORA-01017: listener refused the session", "ORA-01017"},
		{"ERROR pod payments-7f3a is not reachable", "payments-7f3a"},
		{"ERROR moisture 17.9 is above the 14.5 ceiling", "moisture 17.9 is above the 14.5 ceiling"},
		{"ERROR message of 11240331 bytes exceeds the limit of 10000000", "11240331 bytes exceeds the limit of 10000000"},
		{"ERROR schema v12 does not match v11", "v12 does not match v11"},
		{"ERROR cannot load libvips.so.42 for the resizer", "libvips.so.42"},
		{"ERROR x509: certificate signed by unknown authority", "x509: certificate signed by unknown authority"},
		{"ERROR berth 9 cannot be used: it is reserved for the pilot boat", "reserved for the pilot boat"},
		{"ERROR duplicate key value violates constraint orders_pkey", "orders_pkey"},
		{"ERROR the client secret has expired", "client secret has expired"},
		{"ERROR no signing key is configured", "no signing key is configured"},
		{"ERROR acquiring a session failed: ABCDE1234567: the certificate is expired", "ABCDE1234567: the certificate is expired"},
		{"com.example.SealedException: catalogue 2026-Q4 is held until the audit closes", "catalogue 2026-Q4"},
		{"glaze recipe 'copper-red' is not approved", "copper-red"},
	} {
		if text := shown(tc.log, EndingFailed); !strings.Contains(text, "Text:") || !strings.Contains(strings.SplitN(text, "excerpt:", 2)[0], tc.kept) {
			t.Errorf("%q lost %q:\n%s", tc.log, tc.kept, text)
		}
	}
}

// A withheld sentence takes nothing else with it: the facts read from the
// report's structure stay.
func TestReleaseKeepsIndependentFacts(t *testing.T) {
	_, obs := ended(EndingFailed, "ERROR shift ended", "com.example.ShiftRefusedException: the phrase for tonight: marmot tapioca quarrel", "\tat com.example.Shift.run(Shift.java:7)")
	if len(obs) != 1 {
		t.Fatalf("%d failures", len(obs))
	}
	d := obs[0].Detail
	if d.Exception != "com.example.ShiftRefusedException" || d.File != "Shift.java" || d.Line != 7 || !d.Failure.Reported.Redacted && d.Failure.Reported.State != investigation.ReasonWithheld {
		t.Errorf("%+v", d)
	}
}

// What an exception says of itself is the reason an operator looks for,
// though no word of it speaks of a problem. It stays on the operator's
// screen and does not leave the cluster.
func TestReleaseKeepsAnAccountOnlyLocally(t *testing.T) {
	for _, account := range []string{"gate 4 is held for the tide survey", "kiln K-3 is cooling down until 04:30", "the heron nests on the crane"} {
		local := release(account, thrown)
		if local != account {
			t.Errorf("local: %q", local)
		}
		// The same words after a stated problem, for a provider.
		out := releaseOutbound("cannot open file 4: "+account, reported, nil)
		if !strings.HasPrefix(out, "cannot open file 4: ") || strings.Contains(out, account) {
			t.Errorf("outbound: %q", out)
		}
	}
}

// Values that are no ordinary words need more than a sentence around them.
func TestReleaseMasksValuesInAnAccount(t *testing.T) {
	for _, value := range []string{"MittenCanyonCactus", "728228", "copper-ferry-nutmeg-otter", "KQZTRWA482P", "qzkfwp4471", "жемчуг"} {
		for _, text := range []string{"the porter wrote down " + value + " for the night", "cannot open file 4: the porter wrote down " + value + " for the night"} {
			if got := release(text, thrown); strings.Contains(got, value) {
				t.Errorf("local: %q", got)
			}
			if got := releaseOutbound(text, reported, nil); strings.Contains(got, value) {
				t.Errorf("outbound: %q", got)
			}
		}
	}
}

// The last check holds without anything before it.
func TestDiscloseStandsAlone(t *testing.T) {
	for line, want := range map[string]string{
		"  at com.example.Shift.run(Shift.java:7)":             "",
		"operation=acquire_token dependency=dep-4f1a9c27":      "",
		"  at com.example.KQZTRWA482P.run(Shift.java:7)":       "KQZTRWA482P",
		"File \"qzkfwp4471.py\", line 9, in run":               "qzkfwp4471",
		"operation=load dependency=gTNGrc9HfkeJpx7a":           "gTNGrc9HfkeJpx7a",
		"see https://a.example.test/v1/gTNGrc9HfkeJpx7a/items": "gTNGrc9HfkeJpx7a",
	} {
		got := Disclose(line, nil)
		if want == "" && got != line || want != "" && strings.Contains(got, want) {
			t.Errorf("%q became %q", line, got)
		}
	}
}

// A sentence that states a problem may hand over a value as well. For a
// provider no such sentence vouches for a word outside the vocabulary.
func TestOutboundKeepsNoUnknownWord(t *testing.T) {
	for _, sentence := range []string{
		"cannot get in without %s", "door 2 did not accept %s", "tried %s three times, still closed", "nobody but the owner should know %s",
		"only %s is accepted at the desk", "missing: %s", "wrong answer, expected %s", "the value is %s", "%s was refused", "failed to enter %s",
	} {
		for _, value := range []string{"marmot", "marmot tapioca quarrel", "728228", "жемчуг солома", "marmot-tapioca-quarrel-heron"} {
			for _, before := range []string{"", "com.example.ShiftException: ", "cannot open file 4: ", "Caused by: com.example.ShiftException: "} {
				line := before + strings.Replace(sentence, "%s", value, 1)
				got, _ := ExcerptLine("ERROR "+line, nil)
				for _, word := range strings.Fields(value) {
					if strings.Contains(got, word) {
						t.Errorf("%q in %q", word, got)
					}
				}
			}
		}
	}
}

// The fraction of a time is no HTTP status, so it vouches for nothing.
func TestReleaseReadsNoStatusInATime(t *testing.T) {
	for _, at := range []string{"1798087207.531", "1798087207.120"} {
		if got := release(at+" marmot tapioca beside the quarrel", printed); strings.Contains(got, "marmot") {
			t.Errorf("%q", got)
		}
	}
}

// An error number has no such standing after a word for a credential.
func TestReleaseMasksACodeAfterACredential(t *testing.T) {
	for _, text := range []string{"cannot open file 4 with the password: ABCDE1234567: it was refused", "login failed, passcode: ABCDE1234567: access denied"} {
		for _, got := range []string{release(text, reported), releaseOutbound(text, reported, nil)} {
			if strings.Contains(got, "ABCDE1234567") {
				t.Errorf("%q", got)
			}
		}
	}
}

// What is masked in a reason is no name to check.
func TestMaskedNameIsNoSubject(t *testing.T) {
	_, obs := ended(EndingFailed, "com.example.SealedException: catalogue KQZTRWA482P is sealed until the audit closes", "\tat com.example.Shift.run(Shift.java:7)")
	if len(obs) != 1 {
		t.Fatalf("%d failures", len(obs))
	}
	if st := obs[0].Detail.Failure.Statement; strings.Contains(st.Subject+st.State+st.Other, "REDACTED") {
		t.Errorf("%+v", st)
	}
}

// An exception's package may hold a digit without being made up.
func TestReleaseKeepsLibraryNames(t *testing.T) {
	_, obs := ended(EndingFailed, "ERROR job failed", "org.example.auth4j.TrayServiceException: tray 4 is missing", "\tat org.example.auth4j.Http.read(Http.java:73)")
	if len(obs) != 1 || obs[0].Detail.Exception != "org.example.auth4j.TrayServiceException" {
		t.Errorf("%+v", obs)
	}
}
