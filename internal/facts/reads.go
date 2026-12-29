package facts

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Feature is something in lines that 0.6 can't read. No server may meet it before it says that it can (docs/peers.md).
type Feature struct {
	Name string
	// In reports whether a line has it. It's asked about each account and passkey of a baseline as if that had a line of its own.
	In func(*Line) bool
}

// Features has one for every field and version of lines that came after 0.6. A test fails for a field that's missing here.
var Features = []Feature{
	{Restricted, (*Line).restricts},
	{Keys, (*Line).keyed},
}

// Machines are the features of a machine's account. Nobody has to use one before every server can read them all.
var Machines = []string{Restricted, Keys}

// What a server says beside its features while it's configured, since others ask before they use it. It's beta, and in no line.
const (
	// DeviceJoin means that it joins devices, and DeviceHeader that it compares client certificates.
	DeviceJoin, DeviceHeader = "beta-device-join", "beta-device-header"
)

// Says is what a server or the approver says of itself, and only to those that proved who they are. 0.6 says nothing.
type Says struct {
	Version string `json:"version,omitempty"`
	// Reads names the version of lines and the features it can read. Between servers it also names the parts of the beta that are
	// configured, if the server that asks has a portal, which compares devices.
	Reads []string `json:"reads,omitempty"`
}

// Say returns what this build says, which is called release.
func Say(release string) Says {
	reads := []string{version}
	for _, f := range Features {
		reads = append(reads, f.Name)
	}
	return Says{release, reads}
}

// releases matches what a build can be called.
var releases = regexp.MustCompile(`^(?:dev|v([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,4}(?:-rc\.[0-9]{1,4})?)$`)

// Kept returns what may be kept and shown of what another one says: the form of a version, and names that are known here.
func (s Says) Kept() Says {
	if !releases.MatchString(s.Version) {
		s.Version = ""
	}
	known := append(Say("").Reads, DeviceJoin, DeviceHeader)
	s.Reads = slices.DeleteFunc(known, func(name string) bool { return !slices.Contains(s.Reads, name) })
	return s
}

// Lacks reports whether it can't read one of these.
func (s Says) Lacks(needs []string) bool {
	return slices.ContainsFunc(needs, func(name string) bool { return !slices.Contains(s.Reads, name) })
}

// Behind reports whether it's more than one minor version older than another, which isn't supported. A build without a number never is.
func (s Says) Behind(release string) bool {
	if s.Version == "" {
		s.Version = "v0.6.1"
	}
	theirs, ours := releases.FindStringSubmatch(s.Version), releases.FindStringSubmatch(release)
	if theirs == nil || ours == nil || theirs[1] == "" || ours[1] == "" {
		return false
	}
	number := func(text string) int { n, _ := strconv.Atoi(text); return n } // the pattern allows only digits
	if major := number(theirs[1]); major != number(ours[1]) {
		return major < number(ours[1]) && number(ours[2]) > 0
	}
	return number(theirs[2])+1 < number(ours[2])
}

// Needs returns the features that whoever reads the lines must know.
func Needs(lines ...Line) (names []string) {
	var all []Line
	for _, l := range lines {
		people, passkeys := l.parts()
		all = append(all, l)
		for _, a := range people {
			all = append(all, Line{Account: a})
		}
		for _, p := range passkeys {
			all = append(all, Line{Passkey: p})
		}
	}
	for _, f := range Features {
		if slices.ContainsFunc(all, func(l Line) bool { return f.In(&l) }) {
			names = append(names, f.Name)
		}
	}
	return names
}

// LaterVersions returns the versions of the lines that this server only keeps.
func (s *Set) LaterVersions() (names []string) {
	for _, text := range s.Later {
		name, _, _ := strings.Cut(text, ".")
		names = append(names, name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// Partial reports whether some of the lines say something that this version can't read.
func (s *Set) Partial() bool {
	return len(s.Later) > 0 || slices.ContainsFunc(s.Lines, func(l Line) bool { return l.Partial })
}
