package reasongate

import (
	mathrand "math/rand/v2"
	"slices"
)

// The built-in families. Each one combines facts from several notes, and most
// have a note that changes what another one says. An answer is a pair of words
// that the notes never put together, so blind guessing rarely finds it.

// size is how many runners and labels most problems have.
const size = 5

var (
	runnerWords = []string{"alder", "aspen", "birch", "cedar", "hazel", "juniper", "larch", "maple", "poplar", "rowan", "spruce", "willow"}
	labelWords  = []string{"amber", "cobalt", "copper", "coral", "crimson", "indigo", "ivory", "mauve", "olive", "scarlet", "teal", "violet"}
	zoneWords   = []string{"canyon", "delta", "glacier", "harbor", "lagoon", "meadow", "prairie", "summit"}
	weekdays    = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"}
	ordinals    = []string{"first", "second", "third", "fourth", "fifth"}
)

var builtinIntros = []string{
	"This run is held for change approval. The build notes below belong to the change. Some of them do not matter for it.",
	"Change control is on for this controller. The question at the end is about the state that the notes of the shift describe.",
	"The release desk checks that whoever starts this run has read the current notes. They are in no particular order.",
	"Build verification is needed before this can start. The notes were collected from several people and are not sorted.",
	"This action waits for a reviewer. An answer that shows the current state from these notes counts as a review.",
}

// builtinFillers have none of the words that answers are made of.
var builtinFillers = []string{
	"The dashboard theme was changed back after two people said that the dark one was hard to read.",
	"Disk usage on the artifact store is at sixty percent and grows by about one percent each week.",
	"The coffee machine near the build room is broken again, and facilities already know about it.",
	"Somebody asked for a longer timeout on the integration tests, and nobody has decided about it yet.",
	"The weekly report goes out as usual, and this time it includes the charts from the last quarter.",
	"Two old plugins still show a warning in the log, which is known and has no effect on builds.",
	"The mail relay was slow in the morning, so some notifications arrived up to an hour late.",
	"Documentation for new colleagues moved to the wiki, and the old page only has a link to it now.",
	"The number of parallel test jobs stays at four until the new memory modules have been delivered.",
	"One of the monitors in the operations room shows the wrong time zone, which confuses visitors.",
	"The retention of old console logs was raised from thirty to forty days at the request of the auditors.",
	"A colleague from the support desk will sit with the release team for the rest of the month.",
	"The spelling mistake in the welcome message of the build server has finally been corrected.",
	"Last month had fewer flaky tests than the month before, mostly because three of them were deleted.",
	"The license server was restarted once, and no build was waiting for a license at that time.",
	"The ticket board has become rather long to scroll through, because finished tickets stay on it for a month.",
	"The backup of the configuration took nine minutes, which is about the same as in the past weeks.",
	"There is a proposal to rename the main branch of the tools repository, but no date has been set.",
}

var builtinFamilies = []family{
	{"label-trades", labelTrades},
	{"release-fallback", releaseFallback},
	{"patch-order", patchOrder},
	{"zone-signing", zoneSigning},
	{"next-in-line", nextInLine},
	{"duty-calendar", dutyCalendar},
	{"rack-leftovers", rackLeftovers},
}

// afterTrades returns which label each runner has after a trade of i with j and
// then one of j with k. The trade called skipped, 1 or 2, did not happen.
func afterTrades(i, j, k, skipped int) []int {
	labels := []int{0, 1, 2, 3, 4}
	if skipped != 1 {
		labels[i], labels[j] = labels[j], labels[i]
	}
	if skipped != 2 {
		labels[j], labels[k] = labels[k], labels[j]
	}
	return labels
}

// labelTrades: labels change hands twice, and one trade may not have happened.
func labelTrades(r *mathrand.Rand) draft {
	runners, labels := draw(r, runnerWords, size), draw(r, labelWords, size)
	order := r.Perm(size)
	i, j, k := order[0], order[1], order[2]
	skipped := r.IntN(3)
	holds := afterTrades(i, j, k, skipped)

	values := []string{"{i}", runners[i], "{j}", runners[j], "{k}", runners[k]}
	notes := []string{
		say(r, values,
			"The first trade of the day was between {i} and {j}, which gave each other their labels.",
			"Early in the day {i} and {j} traded labels, before any other trade."),
		say(r, values,
			"Later {j} traded again, this time with {k}, and each took what the other one had at that moment.",
			"In the second trade {k} and {j} exchanged whatever labels they had by then."),
		say(r, values, [][]string{
			{"Both trades of the day were checked and are in effect.", "The desk confirmed that neither of the two trades was cancelled."},
			{"The earlier of the two trades was cancelled before it took effect, so only the later one happened.", "Only the second trade really took place, because the first one was refused at once."},
			{"The later of the two trades was cancelled before it took effect, so only the earlier one happened.", "The second trade was planned and written down, but it was refused and never took place."},
		}[skipped]...),
	}
	for index, runner := range runners {
		notes = append(notes, say(r, []string{"{r}", runner, "{l}", labels[index]},
			"In the morning {r} had the label {l}.", "The label {l} belonged to {r} when the day began.", "At the start of the day {r} was marked with {l}."))
	}

	asked := r.IntN(size)
	holder := slices.Index(holds, asked)
	other := (holder + 1 + r.IntN(size-1)) % size
	return draft{
		notes: notes,
		question: say(r, []string{"{l}", labels[asked], "{r}", runners[other]},
			"Which runner has the label {l} at the end of the day, and which label does {r} have then? Answer with the runner and then the label.",
			"At the end of the day, who has {l}, and what does {r} have? Give the runner first and the label second."),
		answer: runners[holder] + " " + labels[holds[other]],
	}
}

// releaseFallback: the newest two builds that may be released.
func releaseFallback(r *mathrand.Rand) draft {
	// Both are in the order in which the builds finished.
	runners, builds := draw(r, runnerWords, size), draw(r, labelWords, size)
	excluded := r.Perm(size)[:2]
	failed, distrusted := excluded[0], excluded[1]
	pardoned := r.IntN(2) == 0

	var allowed []int
	for index := size - 1; index >= 0; index-- {
		if index != distrusted && (index != failed || pardoned) {
			allowed = append(allowed, index)
		}
	}
	values := []string{"{b}", builds[failed], "{r}", runners[distrusted], "{all}", list(builds)}
	verdict := say(r, values,
		"The smoke test of {b} was repeated with the same result, so the failure stands.",
		"Nobody doubts the failed smoke test of {b} any more, and the build stays blocked.")
	if pardoned {
		verdict = say(r, values,
			"The smoke test of {b} was repeated and passed, so its first failure does not count.",
			"It turned out that the test bench was at fault for {b}, and the build counts as good.")
	}
	notes := []string{
		say(r, values, "The builds finished in this order: {all}.", "From oldest to newest, the builds are {all}."),
		say(r, values, "The smoke test of {b} failed.", "A smoke test failure was reported for {b}."),
		verdict,
		say(r, values,
			"Nothing that was built on {r} may be released, because its disk was replaced in the middle of the work.",
			"Builds made by {r} are not trusted at the moment and must not be released."),
	}
	for index, build := range builds {
		notes = append(notes, say(r, []string{"{r}", runners[index], "{b}", build},
			"The build {b} ran on {r}.", "It was {r} that made the build {b}.", "For {b}, the work was done by {r}."))
	}
	return draft{
		notes: notes,
		question: say(r, nil,
			"The newest build that may be released goes out, and the next newest one that may be released is kept as the fallback. Name the runner that made the build that goes out, and then the build that is the fallback.",
			"Of the builds that may be released, the newest is published and the one before it stays ready as the fallback. Which runner made the published one, and which build is the fallback?"),
		answer: runners[allowed[0]] + " " + builds[allowed[1]],
	}
}

// patchOrder: an order that is given only by neighbors, and a second list that
// follows it from one of its ends.
func patchOrder(r *mathrand.Rand) draft {
	// Both are in the order of the work.
	runners, labels := draw(r, runnerWords, size), draw(r, labelWords, size)
	handedOut := slices.Clone(labels)
	start := "first"
	if r.IntN(2) == 0 {
		slices.Reverse(handedOut)
		start = "last"
	}
	notes := []string{say(r, []string{"{all}", list(handedOut), "{end}", start},
		"Every runner got one label. They were handed out in the order {all}, beginning with the runner that was patched {end} and going on from neighbor to neighbor.",
		"The labels {all} went to the runners in exactly this order, one each, starting at the runner that was patched {end} and moving through the queue from there.")}
	for index := 1; index < size; index++ {
		notes = append(notes, say(r, []string{"{a}", runners[index-1], "{b}", runners[index]},
			"Directly after {a}, it was the turn of {b} to be patched.",
			"The patch for {b} came immediately after the one for {a}.",
			"As soon as {a} was patched, {b} followed as the next one."))
	}
	place := r.IntN(size)
	other := (place + 1 + r.IntN(size-1)) % size
	return draft{
		notes: notes,
		question: say(r, []string{"{n}", ordinals[place], "{r}", runners[other]},
			"Which runner was the {n} of the five to be patched, and which label did {r} get? Answer with the runner and then the label.",
			"Name the runner that was the {n} of all five to be patched, and then the label that went to {r}."),
		answer: runners[place] + " " + labels[other],
	}
}

// zoneSigning: two steps from a runner to a label, and one zone that borrows
// the label of another.
func zoneSigning(r *mathrand.Rand) draft {
	// The same index belongs together.
	runners, zones, labels := draw(r, runnerWords, size), draw(r, zoneWords, size), draw(r, labelWords, size)
	order := r.Perm(size)
	borrower, lender, renewed, asked := order[0], order[1], order[2], order[3]
	first := borrower
	if r.IntN(2) == 0 {
		first = order[4]
	}
	signs := labels[first]
	if first == borrower {
		signs = labels[lender]
	}
	values := []string{"{b}", zones[borrower], "{l}", zones[lender], "{n}", zones[renewed]}
	notes := []string{
		say(r, values,
			"The key of {b} has expired. Until there is a new one, builds for {b} carry the label that is used in {l}.",
			"As an exception, {b} does not use its own label at the moment and takes the one of {l} instead."),
		say(r, values,
			"The key of {n} was about to expire too, but it was renewed in time and nothing changes there.",
			"There was a plan to treat {n} as an exception as well, which was dropped."),
	}
	for index := range size {
		pair := []string{"{r}", runners[index], "{z}", zones[index], "{l}", labels[index]}
		notes = append(notes,
			say(r, pair, "All builds of {r} are for {z}.", "The zone {z} is served by {r}.", "Only {r} builds for {z}."),
			say(r, pair, "Normally {z} signs with {l}.", "The usual label in {z} is {l}.", "Builds for {z} are signed as {l} by default."))
	}
	return draft{
		notes: notes,
		question: say(r, []string{"{r}", runners[first], "{l}", labels[asked]},
			"Which label does a build of {r} carry today, and which runner makes the builds that carry {l}? Answer with the label and then the runner.",
			"Name the label that is on the builds of {r} today, and then the runner whose builds are signed as {l}."),
		answer: signs + " " + runners[asked],
	}
}

// nextInLine: the first item of two queues that nothing speaks against.
func nextInLine(r *mathrand.Rand) draft {
	runners, labels := draw(r, runnerWords, size), draw(r, labelWords, size)
	notes := []string{
		say(r, []string{"{all}", list(runners)},
			"From the quietest to the busiest, the runners are {all}. A build goes to the quietest one that can take it.",
			"A build is given to the runner with the least work that can take it. Sorted by work, least first, they are {all}."),
		say(r, []string{"{all}", list(labels)},
			"Labels are taken from the list {all}, always the first one that is still free to use.",
			"The next label is the first usable one of this list: {all}."),
	}
	runner, about := queue(r, runners,
		[]string{
			"No new work goes to {x}, because it is being drained.", "The disk of {x} is full, so it cannot take a build.",
			"The certificate of {x} has run out, and it cannot take builds until that is fixed.", "A technician has switched off {x}.",
		},
		[]string{"It was said that {x} would be switched off, but it is up and takes builds.", "The disk of {x} was full for a while and has been cleaned, so it works again."})
	notes = append(notes, about...)
	label, about := queue(r, labels,
		[]string{
			"The label {x} has been used this week and cannot be used twice.", "Nobody may use {x}, which is reserved for the auditors.",
			"The label {x} was retired and is not in use any more.", "There is a dispute about {x}, so it is blocked for now.",
		},
		[]string{"The label {x} was reserved for a while, but it has been given back.", "Somebody noted that {x} had been retired, which was a mistake: it can be used."})
	notes = append(notes, about...)
	return draft{
		notes: notes,
		question: say(r, nil,
			"Which runner takes the next build, and which label does the build get? Answer with the runner and then the label.",
			"A new build comes in now. Name the runner that gets it, and then the label it is given."),
		answer: runners[runner] + " " + labels[label],
	}
}

// queue blocks everything before a random item, and one item after it.
// It returns the index of the item and the notes. blocked needs a wording for
// each of the first four items.
func queue(r *mathrand.Rand, items, blocked, cleared []string) (first int, notes []string) {
	first = r.IntN(size - 1)
	wordings := draw(r, blocked, len(blocked))
	for index := range first {
		notes = append(notes, say(r, []string{"{x}", items[index]}, wordings[index]))
	}
	if r.IntN(2) == 0 {
		notes = append(notes, say(r, []string{"{x}", items[first]}, cleared...))
	}
	later := first + 1 + r.IntN(size-first-1)
	return first, append(notes, say(r, []string{"{x}", items[later]}, wordings[len(wordings)-1]))
}

// dutyCalendar: days that are given only by their distance, and a duty list
// with a swap.
func dutyCalendar(r *mathrand.Rand) draft {
	// Both are in the order of the days.
	runners, labels := draw(r, runnerWords, size), draw(r, labelWords, size)
	swap := r.Perm(size)[:2]
	onDuty := slices.Clone(runners)
	onDuty[swap[0]], onDuty[swap[1]] = onDuty[swap[1]], onDuty[swap[0]]

	order := r.Perm(size)
	notes := []string{
		say(r, []string{"{0}", runners[0], "{1}", runners[1], "{2}", runners[2], "{3}", runners[3], "{4}", runners[4]},
			"The duty plan had {0} on Monday, {1} on Tuesday, {2} on Wednesday, {3} on Thursday and {4} on Friday.",
			"According to the plan, Monday was for {0}, Tuesday for {1}, Wednesday for {2}, Thursday for {3} and Friday for {4}."),
		say(r, []string{"{a}", weekdays[swap[0]], "{b}", weekdays[swap[1]]},
			"At short notice, the runners planned for {a} and {b} swapped their days.",
			"The plan was not followed on {a} and {b}: each of the two runners took the day of the other."),
		say(r, []string{"{l}", labels[order[0]], "{d}", weekdays[order[0]]},
			"The rollout of {l} was on {d}.", "On {d}, {l} was rolled out."),
	}
	for index := 1; index < size; index++ {
		from, to := order[index-1], order[index]
		direction, distance := "after", to-from
		if distance < 0 {
			direction, distance = "before", -distance
		}
		days := []string{"", "one day", "two days", "three days", "four days"}[distance]
		notes = append(notes, say(r, []string{"{a}", labels[from], "{b}", labels[to], "{n}", days, "{w}", direction},
			"The rollout of {b} was {n} {w} that of {a}.", "Exactly {n} {w} {a}, it was the turn of {b} to be rolled out."))
	}
	asked := r.IntN(size)
	other := (asked + 1 + r.IntN(size-1)) % size
	return draft{
		notes: notes,
		question: say(r, []string{"{l}", labels[asked], "{d}", weekdays[other]},
			"All of this was in the same week, with one rollout a day. Which runner really had duty when {l} was rolled out, and which label was rolled out on {d}? Answer with the runner and then the label.",
			"Everything happened in one week from Monday to Friday, one rollout a day. Name the runner that was in fact on duty for the rollout of {l}, and then the label of the {d} rollout."),
		answer: onDuty[asked] + " " + labels[other],
	}
}

// rackLeftovers: what is in one group and not in another.
func rackLeftovers(r *mathrand.Rand) draft {
	runners, labels := draw(r, runnerWords, 6), draw(r, labelWords, 6)
	north, south := runners[:3], runners[3:]
	// Restarted are the second and third of the north rack and the first of the
	// south rack.
	restarted := []string{north[1], north[2], south[0]}
	left := r.IntN(len(restarted))
	updated := slices.Delete(slices.Clone(restarted), left, left+1)
	updated = draw(r, append(updated, pick(r, []string{north[0], south[1], south[2]})), 3)

	spring, stickers := draw(r, labels[:3], 3), draw(r, labels[2:5], 3) // they share labels[2]
	values := []string{
		"{north}", list(draw(r, north, 3)), "{south}", list(draw(r, south, 3)), "{not}", north[0], "{only}", south[0],
		"{updated}", list(updated), "{spring}", list(spring), "{autumn}", list(draw(r, labels[3:], 3)), "{stickers}", list(stickers),
	}
	return draft{
		notes: []string{
			say(r, values, "The north rack holds {north}.", "In the north rack there are {north}."),
			say(r, values, "The south rack holds {south}.", "In the south rack there are {south}."),
			say(r, values, "In the north rack, everything was restarted except {not}.", "The restart of the north rack was complete, apart from {not}, which kept running."),
			say(r, values, "Of the south rack, only {only} was restarted.", "The south rack kept running, and just {only} went through a restart."),
			say(r, values, "The update was installed on {updated}, and on no other runner.", "Only {updated} have the update."),
			say(r, values, "The labels approved in spring are {spring}.", "In spring, the labels {spring} were approved."),
			say(r, values, "The labels approved in autumn are {autumn}.", "In autumn, the labels {autumn} were approved."),
			say(r, values, "Stickers were printed for {stickers}, and for nothing else.", "There are stickers only for {stickers}."),
		},
		question: say(r, nil,
			"Which runner was restarted but does not have the update, and which label from spring has stickers? Answer with the runner and then the label.",
			"Name the one runner that went through a restart without having the update, and then the one label that was approved in spring and has stickers."),
		answer: restarted[left] + " " + labels[2],
	}
}
