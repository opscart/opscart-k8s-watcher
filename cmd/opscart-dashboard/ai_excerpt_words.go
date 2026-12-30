package main

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// The words the policy vouches for in an excerpt, besides the closed
// vocabulary of logsignal. They serve outgoing text only: the local answer
// has its own rules. A clause that concerns a credential is never asked
// about them (logsignal.ExcerptRules), and a credential the log labels is
// masked afterwards, whatever word it is.
//
// A word belongs here when it says how software works or fails in general.
// Names are recognized by their place instead (ai_excerpt_names.go). A product
// that shares its name with people, as Jackson does, stays off the list.

func wordSet(list string) map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(list) {
		out[w] = true
	}
	return out
}

// technicalWords stay in both modes.
var technicalWords = wordSet(`
	acl acquire acquisition altname altnames assurance auth authn authz certification cipher consul crypto cryptographic decrypt decryption encrypt encryption entra federated federation
	fingerprint iam impersonate kerberos keycloak keystore keytab kms ldap msal mtls oidc padded padding pkix principal properly rbac realm revocation revoked saml sso sts tampered thumbprint truststore
	breaker circuit cidr concurrency concurrent congestion ehlo eof egress firewall ftp gethostbyname getaddrinfo heartbeat hostname imap mail ingress keepalive loopback mesh mqtt multiplex nameserver
	overload plane premature prematurely proxied quic rebalance reconnecting relay retransmit rpc sftp sidecar smtp ssh stub unhealthy vhost waiter websocket webhook
	annotation arg args argv autowire autowired bom charset codec directive dotenv durable env errno flag kwargs knob locale param params placeholder readonly stderr stdin stdout toggle toml writable ini
	aof async blob compact compaction cursor dirty elect election delete deletion flood fsync indices inode lag memtable mongos mount mutation mvcc oldest rdb replicaset segment sstable tablespace unmount vacuum wal watermark
	classpath coroutine cuda dereference dimension dtype embedding garbage heap inference linker lombok loader metaspace mutex nullable nullptr oom overhead precision reflection segfault serializer deserializer
	scheme sigabrt sigint sigkill sigquit sigsegv sigterm tensor vector matrix wasm interop syscall
	abort archive blackout combine corrupted degrade deprecated detach earliest effective elapse evict expiry freeze frozen halt illegal incorrect irrecoverable kick lapse last likely mix mutual mutually obsolete orphan outdated
	padlock rebuild renewal replication retry successor predecessor simultaneous temperature trip unclosed unescaped unlikely unmet unparsable unrecoverable unresolvable unresolved unsupported unterminated unwritable upsert
	appender autoscaler boot cgroup compiler container daemonset deployment dockerfile entrypoint executor garbage helm initializer kubelet kubernetes manifest middleware namespace orchestrator pod probe reconcile reconciler registry
	rollout runc scraper statefulset taint toleration tracer sensor thumbnail
	amqp ansible aws azure bash celery cloudfront containerd curl datadog debian django docker dotnet dynamodb elastic elasticsearch envoy envsubst etcd flask flyway gcp git glibc golang google gradle grafana gunicorn
	hibernate istio javascript jedis jetty jupyter kafka kubectl kustomize lambda lettuce linux liquibase log4j mariadb maven memcached minio mongo mongodb musl mysql nats netty nginx node nodejs npm nuget numpy
	psycopg psycopg2 openssl opensearch opentelemetry oracle otel pandas php pip postgres postgresql prisma prometheus psql pytest python pytorch rabbitmq rails rds redis rust s3 sentinel sidekiq sns spark spring sqlalchemy sqlite sqlserver sqs
	statsd tensorflow terraform tomcat torch typescript ubuntu uvicorn webpack yarn zookeeper
	caller crit desc emerg err fail id ms requestid sec secs statuscode traceid utf
`)

// foreignWords are the function words and the general words for a failure
// in languages applications commonly report in; both modes keep them.
// Words for a credential are logsignal's and only make release stricter.
var foreignWords = wordSet(`
	abierta abierto abrir acceso admite agotado aplicación archivo cerrada cerrado conexión configuración con de del denegado denegada el en encontrada encontrado es espera está están expirado fallo falló falta faltan fichero
	fue iniciar inválida inválido la las los no nueva nuevo nuevos nuevas para permiso permisos por pudo puede puerto rechazada rechazado registrar se servicio servidor sin son tiempo un una valor y ya
	abgelaufen abgelehnt abgebrochen abschnitt anwendung auf ausgefallen berechtigung das datei dem den der die dienst ein eine erreichbar fehler fehlerhaft fehlgeschlagen fehlt fehlen für gefunden geladen geschlossen gestartet
	geöffnet gültig ist kann kein keine konfiguration konfigurationsdatei konnte mit nicht oder sind und ungültig ungültige verbindung verweigert von war werden wert wird wurde zeitüberschreitung zugriff zu
	accès application connexion configuration dans délai démarrer dépassé des du échec échoué erreur est été expiré fermé fermée fichier impossible introuvable invalide le les manquant manquante ouvert ouvrir pas refusé refusée
	serveur sont sur trouvé trouvée une valeur
	acesso aplicação arquivo ausente conexão com configuração da do dos em encontrada erro esgotado falha falhou fechada fechado foi iniciar inválida limite não negada negado permissão recusada são serviço tempo uma válido
	accesso applicazione aprire avviare chiusa chiuso connessione configurazione della di errore fallita fallito il impossibile mancante negato nel non rifiutata scaduto servizio sono trovata trovato valida valido
`)

// businessWords are the reviewed general words for goods, orders, money and
// schedules that Balanced keeps and Strict masks. None names a customer, a
// person or anything of a person's: no word for health, pay, family,
// belief or law belongs here.
var businessWords = wordSet(`
	account agreement allocation allotment approval assortment auction basket berth billing booking brand budget bundle buyer cargo carrier cart catalog catalogue checkout claim commission consignment contract corridor
	coupon courier crew currency delivery depot discount dispatch dock dredging embargo entitlement equipment exchange fare ferry fiscal fleet forecast freight fulfillment fulfilment geocoder grounded grower halt harbor harbour
	instrument insurer inventory invoice itinerary journal kiln ledger licence license lien listing loan lot manifest margin market merchandise merchant mill mortgage order outlet overdue packing pallet parcel payment payout plan
	planner policy port portfolio premium price pricing procurement product promotion purchase quarter quotation quote rate rating rebate receipt recipe reconciliation refund renewal replenishment reservation reserve retail revenue
	roster route sale sales schedule seat seats settlement shelf shift shipment shipping shop sku slot stackable statement stock stocktake storefront subscription supplier supply surcharge tariff tax tender ticket tier toll trade
	trading transfer trial truck turnover valuation vehicle vendor venue vessel voucher voyage warehouse waybill wholesale workshop yard
	almacén asiento asientos ejercicio factura facturas fiscal inventario pedido pedidos bestellung lager rechnung währung zahlung commande entrepôt facture estoque fatura magazzino ordine fattura
`)

// namesakes are product names of technicalWords that people or their
// companies bear too. Written like a name, "Django", none is vouched for.
var namesakes = wordSet(`celery consul django elastic flask helm lambda maven oracle prisma rust sentinel spring`)

// privateWords concern a person's health, status or pay. A type or a
// setting with one of them is not shown.
var privateWords = wordSet(`
	allergy arrest asylum biometric birth clinical consent criminal diagnosis disability disease ethnicity genetic gender hiv hospital immigration medical medication passport patient payroll pregnancy prescription religion salary
	sexual ssn surgery symptom therapy treatment vaccination visa wage welfare
`)

var (
	properName = regexp.MustCompile(`^[A-Z][a-z]+$`)
	// drawnRule is a rule that loggers print around a message.
	drawnRule = regexp.MustCompile(`^-{2,4}$`)
	// currencyCode is a code of ISO 4217 in common use.
	currencyCode = regexp.MustCompile(`^(?:AUD|BRL|CAD|CHF|CNY|CZK|DKK|EUR|GBP|HKD|HUF|INR|JPY|KRW|MXN|NOK|NZD|PLN|SEK|SGD|TRY|USD|ZAR)$`)
)

// excerptWords is what the policy knows of words while one excerpt is built.
type excerptWords struct {
	balanced bool
	// doubtful are the words that may be credentials in this log.
	doubtful map[string]bool
}

func (w excerptWords) knows(part string) bool {
	part = strings.ToLower(part)
	if w.doubtful[part] {
		return false
	}
	if logsignal.PlainWord(part) || logsignal.Inflected(part, technicalWords) || foreignWords[part] {
		return true
	}
	return w.balanced && logsignal.Inflected(part, businessWords)
}

// vouches reports a word every part of which is known, such as
// "acquisition", "BatchSize" or "retention_policy".
func (w excerptWords) vouches(token string) bool {
	if w.doubtful[strings.ToLower(token)] || namesakes[strings.ToLower(token)] && properName.MatchString(token) {
		return false
	}
	if drawnRule.MatchString(token) || w.balanced && currencyCode.MatchString(token) {
		return true
	}
	if strings.Contains(token, "-") {
		w.balanced = false // "billing-worker" is what somebody named a workload
	}
	known, letters := w.parts(token)
	return letters > 0 && known == letters
}

// parts counts the parts of a compound that are words, and those of them
// that are known. A number of up to three digits is no word.
func (w excerptWords) parts(token string) (known, words int) {
	for _, part := range nameParts(token) {
		if strings.Trim(part, "0123456789") == "" {
			if len(part) > 3 {
				words++
			}
			continue
		}
		words++
		if w.knows(part) {
			known++
		}
	}
	return known, words
}

// nameParts are the words of a compound name, split at punctuation and at
// the humps of camel case, unless the whole is one word as "NodeJS" is.
func nameParts(token string) []string {
	var out []string
	for _, piece := range strings.FieldsFunc(token, func(r rune) bool { return strings.ContainsRune("_-.:/$", r) }) {
		if lower := strings.ToLower(piece); technicalWords[lower] || logsignal.PlainWord(lower) {
			out = append(out, piece)
			continue
		}
		runes := []rune(piece)
		start := 0
		for i := 1; i < len(runes); i++ {
			up, digit := unicode.IsUpper(runes[i]), unicode.IsDigit(runes[i])
			if up && (!unicode.IsUpper(runes[i-1]) || i+1 < len(runes) && unicode.IsLower(runes[i+1])) || digit != unicode.IsDigit(runes[i-1]) {
				out, start = append(out, string(runes[start:i])), i
			}
		}
		out = append(out, string(runes[start:]))
	}
	return out
}

// private reports a name with a word for something personal.
func private(name string) bool {
	for _, part := range nameParts(name) {
		if logsignal.Inflected(strings.ToLower(part), privateWords) {
			return true
		}
	}
	return false
}

// Languages written without spaces: a run is read as pieces, the longest
// first, and what is no known piece is masked.
var (
	unspacedRun    = regexp.MustCompile(`[\p{Han}\p{Hiragana}\p{Katakana}ー0-9]*[\p{Han}\p{Hiragana}\p{Katakana}][\p{Han}\p{Hiragana}\p{Katakana}ー0-9]*`)
	unspacedPieces = wordSet(`
		エラー サーバー サービス タイムアウト ファイル 接続 設定 失敗 起動 無効 有効 不正 不足 拒否 権限 期限切れ 読み込み 見つかりません ありません できません できませんでした しました されました ません でした です ます
		が は を の に で と も から まで ため 中 した され いる ない
		错误 失败 连接 配置 文件 无效 超时 拒绝 权限 找不到 不存在 无法 服务 启动 已 未 的 是 在 中`)
	unspacedBusiness = wordSet(`倉庫 棚卸 出庫 入庫 在庫 注文 請求 支払 仓库 库存 订单 发票 盘点`)
)

const longestPiece = 9 // characters

// doubts reports a piece of a run that may be a credential.
func (w excerptWords) doubts(piece string) bool {
	for word := range w.doubtful {
		if strings.Contains(word, piece) {
			return true
		}
	}
	return false
}

func (w excerptWords) unspaced(run string) string {
	var out strings.Builder
	runes, masked := []rune(run), false
	for i := 0; i < len(runes); {
		n := 0
		if unicode.IsDigit(runes[i]) {
			for i+n < len(runes) && unicode.IsDigit(runes[i+n]) {
				n++
			}
			if n > 3 {
				n = 0
			}
		}
		for size := min(longestPiece, len(runes)-i); size > 0 && n == 0; size-- {
			if piece := string(runes[i : i+size]); (unspacedPieces[piece] || w.balanced && unspacedBusiness[piece]) && !w.doubts(piece) {
				n = size
			}
		}
		if n == 0 {
			if !masked {
				out.WriteString("[REDACTED]")
			}
			masked, i = true, i+1
			continue
		}
		out.WriteString(string(runes[i : i+n]))
		masked, i = false, i+n
	}
	return out.String()
}
