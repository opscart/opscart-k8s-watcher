package aianalysis

import "testing"

func maskedRequest() knownText {
	return newKnownText(AnalysisRequest{Evidence: []EvidenceItem{{Type: EvidenceLogExcerpt, Summary: "Selected sanitized container log excerpt", Details: "container=app\n" +
		`ERROR server "orders-db" (10.111.x.x [IP-1]) refused the password of user "dev*** [USER-1]", then of "a** [USER-2]" and "[USER_AB3CDEFGH5JKLMNO]"; secret [SECRET_AB3CDEFGH5JKLMNO] is missing`}}})
}

// An answer may name an identifier as this request holds it.
func TestSentIdentifiersAreNoCredentials(t *testing.T) {
	k := maskedRequest()
	for _, text := range []string{
		"The server refused the password of dev*** [USER-1].", "The password for user [USER_AB3CDEFGH5JKLMNO] is wrong.", "The password for a** [USER-2] at 10.111.x.x [IP-1] is wrong.",
		"The secret [SECRET_AB3CDEFGH5JKLMNO] does not exist.",
	} {
		if k.credentialText(text) {
			t.Errorf("refused %q", text)
		}
	}
}

// The exemption covers the identifier alone, and only one that was sent.
func TestIdentifierFormsCoverNoCredential(t *testing.T) {
	k := maskedRequest()
	for _, text := range []string{
		"The password of dev*** [USER-1] is kQ7xN2mP9vL4sT8w.", "The password is marmot [USER-1].", "password=[USER-1]marmot", "The password of mar*mot7 is wrong.", "password=marmot[USER-1]",
		"Use token kQ7xN2mP9vL4sT8w for [USER_AB3CDEFGH5JKLMNO].", "Use the token kQ7xN2mP[USER-1]9vL4sT8w.", "password=dev*** [USER-1] marmot",
		"Authorization: Bearer kQ7xN2mP9vL4sT8w [IP-1]",
		// Of the same form, but never sent.
		"The password for user [USER_QX7K2MZP4RT6WBN3] is wrong.", "The server refused the password of mar*** [USER-1].",
		"The server refused the password of [user_ab3cdefgh5jklmno].",
	} {
		if !k.credentialText(text) {
			t.Errorf("accepted %q", text)
		}
	}
	// Without such evidence nothing is exempt.
	if none := newKnownText(AnalysisRequest{}); !none.credentialText("The server refused the password of dev*** [USER-1].") {
		t.Error("exempted an identifier no request held")
	}
}

// An identifier form that was never sent is refused as invented, whether or
// not it looks like a credential.
func TestInventedIdentifierForms(t *testing.T) {
	k := maskedRequest()
	for _, text := range []string{
		"The password for user [USER_ZZZZZZZZZZZZZZZZ] is wrong.", "The server refused the password of [SECRET_MARMOTMARMOT5MAR].", "The host [HOST_QX7K2MZP4RT6WBN3] refused the connection.", "The user [USER-9] was refused.",
	} {
		if k.unsafeFinding(text) == "" {
			t.Errorf("accepted %q", text)
		}
	}
	if got := k.unsafeFinding("The server orders-db at 10.111.x.x [IP-1] refused the password of dev*** [USER-1]."); got != "" {
		t.Errorf("refused an identifier that was sent: %s", got)
	}
}

// Part of an identifier is evidence only with the alias it was sent beside.
func TestPartialIdentifiersKeepTheirAlias(t *testing.T) {
	k := maskedRequest()
	for _, text := range []string{
		"The server refused dev*** [USER-1].", `The server refused user "dev***" [USER-1].`, "The server refused [USER-1] (dev***) at 10.111.x.x.", "Neither dev*** [USER-1], a** [USER-2] nor [USER_AB3CDEFGH5JKLMNO] could log in.",
		"The login [USER-1] was refused.", "The **server** refused **dev*** [USER-1]**.", "The server refused the login **twice**.",
	} {
		if k.misnames(text) {
			t.Errorf("refused %q", text)
		}
	}
	for _, text := range []string{
		"The server refused mar*** [USER-1].", "The server refused a** [USER-1].", "The server refused dev*** [USER-2].", "The server refused [USER-1] (a**).", "The server refused adm***.",
		"The server refused devu*** [USER-1].", "The server refused de*** [USER-1].", "The server at 10.112.x.x [IP-1] refused the login.", "The server at 10.111.x.x [IP-2] refused the login.",
		"The server at 10.111.43.x [IP-1] refused the login.", "The server refused dev*** [USER_AB3CDEFGH5JKLMNO].", `The server refused "a**" [USER-1].`,
	} {
		if k.unsafeFinding(text) != reasonInvented {
			t.Errorf("finding accepted %q: %q", text, k.unsafeFinding(text))
		}
		if k.unsafeAdvice("Check whether "+text, false) == "" {
			t.Errorf("advice accepted %q", text)
		}
		r := AnalysisResponse{Summary: text}
		if safeAnalysis(k.req, &r) {
			t.Errorf("scan analysis accepted %q", text)
		}
	}
}
