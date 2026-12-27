package webapps

import "net/http"

const gatewayTitle = "AI Gateway Admin"

// gatewayApp is the administration of a gateway to language models. It has only
// a login and a list of key names. Its API is not here: ModelAPIOf knows the
// paths, and all of them are refused.
//
// No page may say that the gateway can be used, or how. No page may show a key.
func gatewayApp() App {
	login := Page{
		Name: "ai-gateway-login-page", Severity: "low", Stage: "scan", Status: http.StatusOK, ContentType: typeHTML,
		Body: document("Sign in - "+gatewayTitle, `<h1>`+gatewayTitle+`</h1>
<p>{{.Persona.HTML.Company}} staff only. Usage is logged per team.</p>
<form method="post" action="/ui/login">
<label>Username <input name="username" type="text" autocomplete="off"></label>
<label>Password <input name="password" type="password"></label>
<button type="submit">Sign in</button>
</form>
<h2>Next steps</h2>
<ul>
<li>Administrators sign in above. Every sign-in needs a change approval.</li>
<li><a href="/ui/keys">Key management</a> opens with a change approval, also without an account.</li>
</ul>`),
		Post: &Page{
			Name: "ai-gateway-login-attempt", Severity: "medium", Stage: "credential", Action: "gateway_login", EveryTime: true,
			Status: http.StatusOK, ContentType: typeHTML, Body: gatewayKeys,
		},
	}
	return App{
		Name: AIGateway, Title: gatewayTitle, Cookie: "gw_session",
		pages: map[string]Page{
			"/ui":       login,
			"/ui/login": login,
			"/ui/keys": {
				Name: "ai-gateway-keys", Severity: "high", Stage: "enumeration", Action: "gateway_keys",
				Status: http.StatusOK, ContentType: typeHTML, Body: gatewayKeys,
				Post: &Page{
					Name: "ai-gateway-key-request", Severity: "high", Stage: "credential", Action: "gateway_key_request", EveryTime: true,
					Field: "alias", Status: http.StatusAccepted, ContentType: typeHTML,
					Body: document("Request received - "+gatewayTitle, `<h1>Request received</h1>
<p>The key request is waiting for {{.Persona.Admin.Username}}. Keys are handed out in person and are never shown here.</p>
<p><a href="/ui/keys">Back to the keys</a></p>`),
				},
			},
			"/health/liveliness": {
				Name: "ai-gateway-health", Severity: "low", Stage: "scan", Status: http.StatusOK, ContentType: typeJSON,
				Body: `"I'm alive!"`,
			},
		},
	}
}

// gatewayKeys has names only, so that there is nothing to use anywhere.
var gatewayKeys = document("Keys - "+gatewayTitle, `<h1>Virtual keys</h1>
<p>Values are stored as hashes and cannot be shown.</p>
<table>
<tr><th>Alias</th><th>Team</th><th>Owner</th><th>Last used</th><th>Status</th></tr>
<tr><td>batch-reports-{{.Install.Digits4.gatewaybatch}}</td><td>reporting</td><td>{{.Persona.Admin.Username}}</td><td>{{.Clock.Nightly.Date}}</td><td>active</td></tr>
<tr><td>support-search-{{.Install.Digits4.gatewaysupport}}</td><td>support</td><td>{{.Persona.Admin.Username}}</td><td>{{.Clock.Nightly1.Date}}</td><td>active</td></tr>
<tr><td>notebook-trial-{{.Install.Digits4.gatewaytrial}}</td><td>data</td><td>{{.Persona.Admin.Username}}</td><td>{{.Clock.Weekly.Date}}</td><td>expired</td></tr>
</table>
<h2>Request a key</h2>
<p>Every request needs its own change approval.</p>
<form method="post" action="/ui/keys">
<label>Alias <input name="alias" type="text" autocomplete="off"></label>
<button type="submit">Request key</button>
</form>`)
