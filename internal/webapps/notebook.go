package webapps

import "net/http"

const notebookTitle = "Notebook Server"

// notebookApp is a notebook server with a file browser and a terminal. The
// terminal looks its replies up in a list. It has no secrets.
func notebookApp() App {
	files := Page{
		Name: "notebook-files", Severity: "medium", Stage: "enumeration", Action: "notebook_files",
		Status: http.StatusOK, ContentType: typeHTML, Body: notebookFiles,
	}
	notebook := func(title, cells string) Page {
		return Page{
			Name: "notebook-file", Severity: "medium", Stage: "enumeration", Action: "notebook_files",
			Status: http.StatusOK, ContentType: typeHTML,
			Body: document(title+" - "+notebookTitle, "<h1>"+title+"</h1>\n"+cells+"\n"+`<p><a href="/tree">Files</a> | <a href="/terminals/1">Terminal</a></p>`),
		}
	}
	api := func(status int, action, body string) Page {
		return Page{Name: "notebook-api", Severity: "medium", Stage: "enumeration", Action: action, Status: status, ContentType: typeJSON, Body: body}
	}
	return App{
		Name: Notebook, Title: notebookTitle, Cookie: "nb_session",
		pages: map[string]Page{
			"/login": {
				Name: "notebook-login-page", Severity: "low", Stage: "scan", Status: http.StatusOK, ContentType: typeHTML,
				Body: document("Sign in - "+notebookTitle, `<h1>`+notebookTitle+`</h1>
<p>Shared notebooks of the data team at {{.Persona.HTML.Company}}.</p>
<form method="post" action="/login">
<label>Password or token <input name="password" type="password"></label>
<button type="submit">Log in</button>
</form>
<h2>Next steps</h2>
<ul>
<li>Log in above. Every login needs a change approval.</li>
<li><a href="/tree">Files</a> and the <a href="/terminals/1">terminal</a> open with a change approval, also without a password.</li>
</ul>`),
				Post: &Page{
					Name: "notebook-login-attempt", Severity: "medium", Stage: "credential", Action: "notebook_login", EveryTime: true,
					Status: http.StatusOK, ContentType: typeHTML, Body: notebookFiles,
				},
			},
			"/logout": {
				Name: "notebook-logout", Severity: "low", Stage: "scan", Status: http.StatusOK, ContentType: typeHTML,
				Body: document("Logged out - "+notebookTitle, `<h1>Logged out</h1><p><a href="/login">Log in again</a></p>`),
			},
			"/tree": files,
			"/lab":  files,
			"/notebooks/churn_report.ipynb": notebook("churn_report.ipynb", `<p>Monthly churn by plan. Owner: {{.Persona.Admin.Username}}</p>
<pre>In [1]: import pandas as pd
        orders = pd.read_parquet("data/orders.parquet")
        orders.shape
Out[1]: (4{{.Install.Digits4.orders}}, 14)</pre>
<pre>In [2]: orders.groupby("plan").churned.mean().round(3)
Out[2]: plan
        basic       0.0{{.Install.Digits4.churnbasic}}
        business    0.0{{.Install.Digits4.churnbusiness}}</pre>`),
			"/notebooks/invoice_export.ipynb": notebook("invoice_export.ipynb", `<p>Checks the nightly export before finance gets it.</p>
<pre>In [1]: source = "{{.Install.Host.db}}.{{.Persona.Domain}}"
        run_date = "{{.Clock.Nightly.Date}}"</pre>
<pre>In [2]: check_totals(source, run_date)
Out[2]: 'ok: {{.Install.Digits4.invoices}} invoices, 0 differences'</pre>`),
			"/notebooks/capacity_plan.ipynb": notebook("capacity_plan.ipynb", `<p>Disk and memory of the notebook host for the next quarter.</p>
<pre>In [1]: usage.tail(2)
Out[1]:    day         disk_gb  mem_gb
        0  {{.Clock.Nightly1.Date}}  212.4    18.1
        1  {{.Clock.Nightly.Date}}  213.0    18.3</pre>`),
			"/terminals/1": {
				Name: "notebook-terminal", Severity: "high", Stage: "enumeration", Action: "notebook_terminal",
				Status: http.StatusOK, ContentType: typeHTML, Body: notebookConsole,
				Post: &Page{
					Name: "notebook-command", Severity: "high", Stage: "command", Action: "notebook_command", EveryTime: true,
					Field: "command", Terminal: true, Status: http.StatusOK, ContentType: typeHTML,
				},
			},
			"/api": {
				Name: "notebook-version", Severity: "low", Stage: "scan", Status: http.StatusOK, ContentType: typeJSON,
				Body: `{"version": "2.14.2"}`,
			},
			"/api/contents": api(http.StatusOK, "notebook_files", `{"name": "", "path": "", "type": "directory", "writable": false, "format": "json", "content": [`+
				`{"name": "churn_report.ipynb", "path": "churn_report.ipynb", "type": "notebook", "last_modified": "{{.Clock.File.churn}}"}, `+
				`{"name": "invoice_export.ipynb", "path": "invoice_export.ipynb", "type": "notebook", "last_modified": "{{.Clock.File.invoice}}"}, `+
				`{"name": "capacity_plan.ipynb", "path": "capacity_plan.ipynb", "type": "notebook", "last_modified": "{{.Clock.File.capacity}}"}]}`),
			"/api/terminals": api(http.StatusOK, "notebook_files", `[{"name": "1", "last_activity": "{{.Clock.Nightly.End}}"}]`),
			"/api/kernelspecs": api(http.StatusOK, "notebook_files", `{"default": "python3", "kernelspecs": {"python3": {"name": "python3", `+
				`"spec": {"display_name": "Python 3 (ipykernel)", "language": "python"}}}}`),
			"/api/status": api(http.StatusOK, "notebook_files", `{"connections": 0, "kernels": 0, "started": "{{.Clock.Nightly1.End}}", "last_activity": "{{.Clock.Nightly.End}}"}`),
		},
		prefixes: []string{
			"/notebooks/", "/terminals/", "/tree/", "/lab/", "/api/contents/", "/api/terminals/", "/api/kernels", "/api/sessions",
		},
		missing: Page{
			Name: "notebook-not-found", Severity: "low", Stage: "scan", Status: http.StatusNotFound, ContentType: typeJSON,
			Body: `{"message": "Not Found", "reason": null}`,
			Post: &Page{
				Name: "notebook-not-found", Severity: "medium", Stage: "enumeration", Status: http.StatusForbidden, ContentType: typeJSON,
				Body: `{"message": "Forbidden", "reason": null}`,
			},
		},
		outputs: map[string]string{
			"whoami":   "notebook",
			"id":       "uid=1001(notebook) gid=1001(notebook) groups=1001(notebook)",
			"pwd":      "/srv/notebooks",
			"hostname": "{{.Persona.Hostname}}",
			"uname":    "Linux",
			"uname -a": "{{.Persona.Kernel.Uname}}",
			"ls":       "capacity_plan.ipynb  churn_report.ipynb  data  invoice_export.ipynb",
			"ls -la": "total 188\n" +
				"drwxr-xr-x 3 notebook notebook  4096 {{.Clock.SetupListed}} .\n" +
				"drwxr-xr-x 5 root     root      4096 {{.Clock.SetupListed}} ..\n" +
				"-rw-r--r-- 1 notebook notebook 41873 {{.Clock.SetupListed}} capacity_plan.ipynb\n" +
				"-rw-r--r-- 1 notebook notebook 86310 {{.Clock.SetupListed}} churn_report.ipynb\n" +
				"drwxr-xr-x 2 notebook notebook  4096 {{.Clock.SetupListed}} data\n" +
				"-rw-r--r-- 1 notebook notebook 38122 {{.Clock.SetupListed}} invoice_export.ipynb",
			"ps": "    PID TTY          TIME CMD\n" +
				"  {{.Install.PID.notebook}} pts/0    00:00:00 bash",
			"uptime": " {{.Clock.Time}} up {{.Clock.Uptime}},  1 user,  load average: 0.08, 0.05, 0.01",
			"env":    "HOME=/srv/notebooks\nLANG=C.UTF-8\nPATH=/usr/local/bin:/usr/bin:/bin\nSHELL=/bin/bash\nUSER=notebook",
			"cat":    "cat: Permission denied",
			"sudo":   "sudo: a password is required",
			"curl":   "curl: (6) Could not resolve host",
			"wget":   "wget: unable to resolve host address",
			"cd":     "", "echo": "", "export": "", "touch": "", "mkdir": "", "chmod": "", "rm": "", "exit": "",
		},
	}
}

var notebookFiles = document("Files - "+notebookTitle, `<h1>Files</h1>
<table>
<tr><th>Name</th><th>Last modified</th></tr>
<tr><td><a href="/notebooks/churn_report.ipynb">churn_report.ipynb</a></td><td>{{.Clock.File.churn}}</td></tr>
<tr><td><a href="/notebooks/invoice_export.ipynb">invoice_export.ipynb</a></td><td>{{.Clock.File.invoice}}</td></tr>
<tr><td><a href="/notebooks/capacity_plan.ipynb">capacity_plan.ipynb</a></td><td>{{.Clock.File.capacity}}</td></tr>
</table>
<p>Running: <a href="/terminals/1">Terminal 1</a></p>`)

var notebookConsole = document("Terminal 1 - "+notebookTitle, `<h1>Terminal 1</h1>
<p>Every command needs its own change approval.</p>
<form method="post" action="/terminals/1">
<label>notebook@{{.Persona.Hostname}}:~$ <input name="command" type="text" autocomplete="off" size="60"></label>
<button type="submit">Run</button>
</form>
<p><a href="/tree">Files</a></p>`)

// TerminalPage returns the page for the output of a command. output must be safe
// in HTML.
func TerminalPage(output string) string {
	return document("Terminal 1 - "+notebookTitle, "<h1>Terminal 1</h1>\n<pre>"+output+"</pre>\n"+
		`<form method="post" action="/terminals/1">
<label>$ <input name="command" type="text" autocomplete="off" size="60"></label>
<button type="submit">Run</button>
</form>
<p>Every command needs its own change approval. <a href="/tree">Files</a></p>`)
}
