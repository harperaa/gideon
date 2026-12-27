package trail

// The texts of the trail. They are statements only, name no address, and link to
// nothing outside of the service that shows them. They say "at this address" and
// not "on this host", because a service with hostRole has another host name.
const (
	accountText = `
## Shell account

The shell service at this address knows the release account ` + "`%s`" + `. How its password is formed is part of the [developer notes](%s). The facts behind it are in the [overview](%s). The account has one file of its own, ` + "`%s`" + `.
`

	ruleText = `
## Release account

The password of the release account follows the release train and is in no file. It has four parts, with a hyphen between each: the codename of the train spelled backwards in lower case, the weekday of the freeze in lower case, the sum of the two rack numbers, and the word example.
`

	factsText = `
## Release train

The train has the codename %s. The freeze is on every %s. Its artifacts are in the racks %d and %d.
`

	openNoteText = `Notes of the release account

The build server at this address has a handover page for each shift.
This shift is called %s, and its ticket has the number %d.
The page is in the folder handover. Its name is the name of the shift,
spelled backwards in lower case, then a hyphen, then twice the number
of the ticket. No other page links to it.
`

	lastNoteText = `Notes of the release account

This shift is called %s. Its handover is complete, and nothing is open.
`

	pageText = `<!DOCTYPE html>
<html lang="en">
<head><title>Shift handover [Jenkins]</title><meta name="ROBOTS" content="NOFOLLOW"></head>
<body>
<h1>Shift handover</h1>
<p>One item of this shift is open: nobody has confirmed the version of the server since the last maintenance.</p>
<p>The version is visible in the <a href="/script">Script Console</a> of this server. The console has a short approval form in front of it.</p>
<p><a href="/">Dashboard</a></p>
</body>
</html>
`
)
