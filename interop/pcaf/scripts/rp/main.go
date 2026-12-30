// Command rp is a Relying Party for eudi-pcaf's Relying Party suite:
// verifier.Transactions behind a control API the suite's adapter
// (interop/pcaf/adapter) drives. It configures the verifier with the
// trust, queries and policy the adapter hands it, starts presentations,
// and reports what each came to; the wallet's endpoints are
// Transactions' own handlers, and /return is the front end a same-device
// presentation comes back to.
//
//	rp -make-tls DIR
//	rp -listen 127.0.0.1:PORT -tls DIR -page http://127.0.0.1:PORT
//
// Development assurance, for loopback addresses only: a test tool, never
// a deployment.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// sessionCookie carries the browser binding of the user agent that
// started a presentation.
const sessionCookie = "rp_session"

// presentation is one the suite started.
type presentation struct {
	txs      *verifier.Transactions
	binding  string
	dcapi    verifier.BegunDCAPI
	verified *verifier.VerifyResponseResult // set by TransactionsConfig.Accept
	refusal  *refusal
}

// refusal is why an answer was refused, for the run's evidence.
type refusal struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

// relyingParty holds one engine per attestation category, each with a
// store that outlives a trust refresh, so open presentations do too.
type relyingParty struct {
	base, page string // the HTTPS origin, and the loopback one of the DC API page

	mu            sync.Mutex
	setup         setup
	engines       map[string]*verifier.Transactions
	stores        map[string]verifier.TransactionStore
	presentations map[string]*presentation
	statusCache   *statuslist.Cache
}

func newRelyingParty(base, page string) *relyingParty {
	return &relyingParty{
		base: base, page: page,
		engines:       map[string]*verifier.Transactions{},
		stores:        map[string]verifier.TransactionStore{},
		presentations: map[string]*presentation{},
		statusCache:   statuslist.NewCache(statuslist.CacheOptions{}),
	}
}

func (rp *relyingParty) store(category string) verifier.TransactionStore {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if rp.stores[category] == nil {
		rp.stores[category] = storage.NewVerifierTransactionStore()
	}
	return rp.stores[category]
}

// record changes the presentation id under the lock. Its transaction can
// be answered before begin has recorded it, so it's made on demand.
func (rp *relyingParty) record(id string, change func(*presentation)) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if rp.presentations[id] == nil {
		rp.presentations[id] = &presentation{}
	}
	change(rp.presentations[id])
}

func (rp *relyingParty) presentation(id string) (presentation, bool) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	p := rp.presentations[id]
	if p == nil || p.txs == nil {
		return presentation{}, false
	}
	return *p, true
}

// configure is POST /control/setup, at the start of a run and when the
// suite changes its trust lists.
func (rp *relyingParty) configure(w http.ResponseWriter, r *http.Request) error {
	var s setup
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		return err
	}
	engines := map[string]*verifier.Transactions{}
	for category := range s.Attestations {
		txs, err := rp.engine(category, s)
		if err != nil {
			return fmt.Errorf("%s: %w", category, err)
		}
		engines[category] = txs
	}
	rp.mu.Lock()
	rp.setup, rp.engines = s, engines
	rp.mu.Unlock()
	return reply(w, http.StatusOK, map[string]int{"engines": len(engines)})
}

// begin is POST /control/begin: a same-device presentation by redirects,
// or one over the Digital Credentials API.
func (rp *relyingParty) begin(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Query, Flow string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return err
	}
	rp.mu.Lock()
	query, ok := rp.setup.Queries[in.Query]
	txs := rp.engines[query.Category]
	rp.mu.Unlock()
	if !ok || txs == nil {
		return fmt.Errorf("query %q isn't configured", in.Query)
	}
	binding, err := randomToken()
	if err != nil {
		return err
	}
	if in.Flow == "dc-api" {
		begun, err := txs.BeginDCAPI(r.Context(), query.DCQL, binding, rp.page)
		if err != nil {
			return err
		}
		rp.record(begun.ID, func(p *presentation) { p.txs, p.binding, p.dcapi = txs, binding, begun })
		return reply(w, http.StatusOK, map[string]string{"id": begun.ID, "page": rp.page + "/dc/" + begun.ID})
	}
	begun, err := txs.BeginWith(r.Context(), verifier.BeginOptions{Query: query.DCQL, BrowserBinding: binding, SameDevice: true})
	if err != nil {
		return err
	}
	rp.record(begun.ID, func(p *presentation) { p.txs, p.binding = txs, binding })
	return reply(w, http.StatusOK, map[string]string{"id": begun.ID, "uri": begun.Link, "session": sessionCookie + "=" + binding})
}

// result is GET /control/result/{id}: the back end's verification
// result, which exists once the answer verified, whether or not the
// browser has come back for it. It is what Accept was handed, reported
// only once the transaction completed with it.
//
// The suite's wallet opens the redirect_uri itself, without the session
// of the user agent that asked, so Transactions takes it for another
// browser, releases it nothing and closes the request: closed after its
// answer verified, then, is a verified presentation too. Nothing else here
// closes one.
func (rp *relyingParty) result(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	p, ok := rp.presentation(id)
	if !ok {
		return fmt.Errorf("no presentation %q", id)
	}
	out := struct {
		Status    string   `json:"status"`
		Result    any      `json:"result,omitempty"`
		Refusal   *refusal `json:"refusal,omitempty"`
		LastError string   `json:"last_error,omitempty"`
	}{Status: "pending", Refusal: p.refusal}
	view, err := p.txs.Lookup(r.Context(), id, p.binding)
	if err != nil {
		return err
	}
	out.LastError = view.LastError
	switch view.Status {
	case verifier.TransactionDone, verifier.TransactionAwaitingRedirect, verifier.TransactionClosed:
		out.Status, out.Result = "verified", p.verified
	case verifier.TransactionExpired:
		out.Status = "rejected"
	default:
		if p.refusal != nil || view.LastError != "" {
			out.Status = "rejected"
		}
	}
	return reply(w, http.StatusOK, out)
}

// comeBack is GET /return, the redirect_uri: it redeems the response_code
// for the user agent whose session started the presentation.
func (rp *relyingParty) comeBack(w http.ResponseWriter, r *http.Request) error {
	code, session := r.URL.Query().Get("response_code"), sessionOf(r)
	rp.mu.Lock()
	engines := make([]*verifier.Transactions, 0, len(rp.engines))
	for _, txs := range rp.engines {
		engines = append(engines, txs)
	}
	rp.mu.Unlock()
	for _, txs := range engines {
		view, err := txs.Redeem(r.Context(), code, session)
		if errors.Is(err, verifier.ErrTransactionUnknown) {
			continue // another category's store may have it
		}
		return showResult(w, view, err)
	}
	return showResult(w, verifier.TransactionView{}, verifier.ErrTransactionUnknown)
}

// show is GET /show/{id}: the front end, opened without the redirect.
func (rp *relyingParty) show(w http.ResponseWriter, r *http.Request) error {
	p, ok := rp.presentation(r.PathValue("id"))
	if !ok {
		return showResult(w, verifier.TransactionView{}, verifier.ErrTransactionUnknown)
	}
	view, err := p.txs.Lookup(r.Context(), r.PathValue("id"), sessionOf(r))
	return showResult(w, view, err)
}

func showResult(w http.ResponseWriter, view verifier.TransactionView, err error) error {
	if err != nil {
		return reply(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	}
	return reply(w, http.StatusOK, map[string]any{"status": view.Status, "result": view.Result})
}

func sessionOf(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// dcPage makes the Digital Credentials API request in the browser, and
// posts back what the wallet answered.
var dcPage = template.Must(template.New("dc").Parse(`<!doctype html><title>presentation</title><script>
(async () => {
  const credential = await navigator.credentials.get({ digital: { requests: [{{.}}] } });
  await fetch(location.pathname, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(credential.data) });
  document.title = 'done';
})();
</script>`))

func (rp *relyingParty) dcapiPage(w http.ResponseWriter, r *http.Request) error {
	p, ok := rp.presentation(r.PathValue("id"))
	if !ok {
		return reply(w, http.StatusNotFound, nil)
	}
	return dcPage.Execute(w, p.dcapi.Request)
}

func (rp *relyingParty) dcapiResponse(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	p, ok := rp.presentation(id)
	if !ok {
		return reply(w, http.StatusNotFound, nil)
	}
	var data json.RawMessage
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, verifier.MaxDCAPIResponseBytes)).Decode(&data)
	if err == nil {
		_, err = p.txs.HandleDCAPIResponse(r.Context(), id, p.binding, data)
	}
	if err != nil {
		return reply(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	}
	return reply(w, http.StatusOK, struct{}{})
}

// wallet serves an engine's own handler for the wallet.
func (rp *relyingParty) wallet(handler func(*verifier.Transactions) http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rp.mu.Lock()
		txs := rp.engines[r.PathValue("category")]
		rp.mu.Unlock()
		if txs == nil {
			http.NotFound(w, r)
			return
		}
		handler(txs).ServeHTTP(w, r)
	}
}

func (rp *relyingParty) handler() http.Handler {
	mux := http.NewServeMux()
	for pattern, h := range map[string]func(http.ResponseWriter, *http.Request) error{
		"POST /control/setup":      rp.configure,
		"POST /control/begin":      rp.begin,
		"GET /control/result/{id}": rp.result,
		"GET /return":              rp.comeBack,
		"GET /show/{id}":           rp.show,
		"GET /dc/{id}":             rp.dcapiPage,
		"POST /dc/{id}":            rp.dcapiResponse,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := h(w, r); err != nil {
				log.Printf("%s: %v", pattern, err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		})
	}
	mux.HandleFunc("/e/{category}/request/{id}", rp.wallet((*verifier.Transactions).RequestObjectHandler))
	mux.HandleFunc("/e/{category}/response", rp.wallet((*verifier.Transactions).ResponseHandler))
	return mux
}

func reply(w http.ResponseWriter, status int, body any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(body)
}

func main() {
	makeTLS := flag.String("make-tls", "", "write a CA and a certificate for 127.0.0.1 to this directory, and exit")
	listen := flag.String("listen", "", "loopback address of the HTTPS listener")
	page := flag.String("page", "", "the Digital Credentials API page's origin, a plain HTTP one at a loopback address, which it listens at")
	tlsDir := flag.String("tls", "", "the -make-tls directory")
	flag.Parse()
	if *makeTLS != "" {
		if err := writeTLS(*makeTLS); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *listen == "" || *page == "" || *tlsDir == "" {
		log.Fatal("rp: -listen, -page and -tls are required")
	}
	origin, err := url.Parse(*page)
	if err != nil || origin.Host == "" || origin.String() != origin.Scheme+"://"+origin.Host {
		log.Fatalf("rp: -page %q isn't an origin", *page)
	}
	handler := newRelyingParty("https://"+*listen, *page).handler()
	serve := func(addr string) *http.Server {
		return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	}
	failed := make(chan error, 2)
	go func() { failed <- serve(origin.Host).ListenAndServe() }()
	go func() {
		failed <- serve(*listen).ListenAndServeTLS(filepath.Join(*tlsDir, "server.pem"), filepath.Join(*tlsDir, "server.key"))
	}()
	log.Fatal(<-failed)
}

// onAccept and onRefused record what the engine made of an answer.
func (rp *relyingParty) onAccept(_ context.Context, id string, result verifier.VerifyResponseResult) error {
	rp.record(id, func(p *presentation) { p.verified = &result })
	return nil
}

func (rp *relyingParty) onRefused(_ context.Context, id string, err error) {
	refused := &refusal{Error: err.Error()}
	var reasoned *verifier.Error
	if errors.As(err, &reasoned) {
		refused.Reason = string(reasoned.Reason())
	}
	rp.record(id, func(p *presentation) { p.refusal = refused })
}
