package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// Generated credentials and identifiers in the forms the policy recognizes,
// through the whole outbound path in both modes. The seed is fixed; a failure
// prints its case.

func randomWord(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

const (
	lowerLetters = "abcdefghijklmnopqrstuvwxyz"
	mixedLetters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
)

func TestNoCredentialInRecognizedForms(t *testing.T) {
	r := rand.New(rand.NewPCG(13, 1))
	places := []string{
		`ERROR password authentication failed for user "app" password=%s`, `ERROR FATAL: 28P01: password authentication failed for user "app", password: %s`,
		`ERROR 1045 (28000): Access denied for user 'app'@'10.1.2.3' (using password: %s)`, `ERROR ORA-01017: invalid username/password; logon denied, password was %s`,
		`ERROR cannot connect to postgres://app:%s@orders-db:5432/orders?sslmode=disable`, `ERROR cannot connect to redis://:%s@10.1.2.3:6379/0`,
		`ERROR Host=orders-db;Port=5432;Username=app;Password=%s;Database=orders`, `ERROR Server=tcp:orders-db,1433;User ID=app;Password=%s;Encrypt=True`,
		`ERROR jdbc:postgresql://orders-db:5432/orders?user=app&password=%s refused`, `ERROR GET https://api.example.test/v1/items?access_token=%s returned 401`,
		`ERROR WRONGPASS invalid username-password pair or user is disabled. AUTH app %s`, `ERROR Authorization: Bearer %s rejected with status 401`,
		`ERROR SQLSTATE[28P01] secret=%s`, `ERROR open /var/run/secrets/kubernetes.io/serviceaccount/token: %s`, `ERROR X-Api-Key: %s, status 403`,
		`{"level":"error","msg":"login failed for user \"app\"","error":"password=%s"}`, `level=error msg="dial tcp 10.1.2.3:6379: refused" err="token=%s"`,
		`psycopg2.OperationalError: connection to server at "orders-db" (10.1.2.3), port 5432 failed: password=%s`,
		`System.Data.SqlClient.SqlException (0x80131904): Login failed for user 'app'. Password=%s`,
	}
	secrets := map[string]func() string{
		"mixed":        func() string { return randomWord(r, mixedLetters, 18) },
		"word":         func() string { return "zq" + randomWord(r, lowerLetters, 7) },
		"words":        func() string { return "zq" + randomWord(r, lowerLetters, 5) + "-" + randomWord(r, lowerLetters, 6) },
		"looks a code": func() string { return "ORA-" + randomWord(r, "123456789", 6) },
		"uuid": func() string {
			h := func(n int) string { return randomWord(r, "0123456789abcdef", n) }
			return h(8) + "-" + h(4) + "-" + h(4) + "-" + h(4) + "-" + h(12)
		},
	}
	cases := 0
	for kind, secret := range secrets {
		for _, place := range places {
			for range 10 {
				value := secret()
				line := strings.Replace(place, "%s", value, 1)
				strict, balanced := sentLine(testPolicy("orders-db"), line), balancedLine(balancedPolicy(newIdentifierMasks(), "a"), line)
				cases++
				for _, got := range []string{strict, balanced} {
					if strings.Contains(strings.ToLower(got), strings.ToLower(value)) || strings.Contains(got, value[:6]) {
						t.Fatalf("%s: %s\nsent %s", kind, line, got)
					}
				}
			}
		}
	}
	t.Logf("%d cases", cases)
}

// No complete address or login leaves in either mode, and Balanced shows of
// a private address its first two parts and nothing else.
func TestNoCompleteIdentifier(t *testing.T) {
	r := rand.New(rand.NewPCG(13, 2))
	places := []string{
		`ERROR dial tcp %a:5432: connect: connection refused`, `ERROR cannot reach %a`, `Error: connect ECONNREFUSED %a:6379`,
		`ERROR GET http://%a:8080/health returned 503`, `ERROR upstream=%a refused`, `ERROR host=%a port=5432 failed`,
		`ERROR connection to server at "%a", port 5432 failed: password authentication failed for user "%u"`,
		`ERROR 1045 (28000): Access denied for user '%u'@'%a' (using password: YES)`, `ERROR no pg_hba.conf entry for host "%a", user "%u", database "orders"`,
		`ERROR Host=%a;Username=%u;Password=x`, `{"level":"error","msg":"dial tcp %a:5432: refused","error":"login failed for user '%u'"}`,
		`redis.exceptions.ConnectionError: Error 111 connecting to %a:6379. Connection refused.`, `ERROR peers [%a, %a] refused`,
	}
	octet := func() int { return r.IntN(256) }
	addresses := map[string]func() string{
		"10/8":       func() string { return fmt.Sprintf("10.%d.%d.%d", octet(), 100+r.IntN(150), 100+r.IntN(150)) },
		"172.16/12":  func() string { return fmt.Sprintf("172.%d.%d.%d", 16+r.IntN(16), 100+r.IntN(150), 100+r.IntN(150)) },
		"192.168/16": func() string { return fmt.Sprintf("192.168.%d.%d", 100+r.IntN(150), 100+r.IntN(150)) },
		"public":     func() string { return fmt.Sprintf("203.%d.%d.%d", octet(), 100+r.IntN(150), 100+r.IntN(150)) },
		"ipv6":       func() string { return fmt.Sprintf("2001:db8:%x::%x", 4096+r.IntN(4000), 4096+r.IntN(4000)) },
	}
	logins := []string{"devuser", "billingadmin", "orders_ro", "alice", "john.smith", "jsmith", "acme_app"}
	for kind, address := range addresses {
		for _, place := range places {
			for _, login := range logins {
				a := address()
				line := strings.NewReplacer("%a", a, "%u", login).Replace(place)
				strict, balanced := sentLine(testPolicy(), line), balancedLine(balancedPolicy(newIdentifierMasks(), "a"), line)
				for _, got := range []string{strict, balanced} {
					if strings.Contains(got, a) || strings.Contains(got, login) || showsAddress(got) {
						t.Fatalf("%s: %s\nsent %s", kind, line, got)
					}
				}
				parts := strings.Split(a, ".")
				if len(parts) != 4 {
					continue
				}
				head, tail := parts[0]+"."+parts[1]+".", parts[2]+"."+parts[3]
				if strings.Contains(strict, head) || strings.Contains(balanced, tail) || strings.Contains(balanced, head) != (kind != "public") {
					t.Fatalf("%s: %s\nstrict %s\nbalanced %s", kind, line, strict, balanced)
				}
			}
		}
	}
}
