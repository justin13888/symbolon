package peers

import (
	"slices"
	"strings"
)

// Which part of a User-Agent means what. Order matters: most browsers also name the ones they imitate.
var (
	browsers = []string{"Edg=Edge", "OPR/=Opera", "Firefox=Firefox", "FxiOS=Firefox", "CriOS=Chrome", "Chrome=Chrome", "Safari=Safari"}
	systems  = []string{"iPhone=iPhone", "iPad=iPad", "Android=Android", "Windows=Windows", "Mac OS X=Mac", "CrOS=ChromeOS", "Linux=Linux"}
)

// unknownAgent stands for every other User-Agent.
const unknownAgent = "Unknown browser"

// AgentName shortens a User-Agent to what a person recognises.
func AgentName(agent string) string {
	find := func(names []string) string {
		for _, name := range names {
			key, label, _ := strings.Cut(name, "=")
			if strings.Contains(agent, key) {
				return label
			}
		}
		return ""
	}
	app, system := find(browsers), find(systems)
	switch {
	case app != "" && system != "":
		return app + " on " + system
	case app+system != "":
		return app + system
	}
	return unknownAgent
}

// agentNames is everything AgentName returns, so that a peer can't have the portal show words of its own.
var agentNames = func() []string {
	all := []string{unknownAgent}
	for _, app := range append([]string{""}, browsers...) {
		for _, system := range append([]string{""}, systems...) {
			_, app, _ := strings.Cut(app, "=")
			_, system, _ := strings.Cut(system, "=")
			if app != "" && system != "" {
				system = " on " + system
			}
			all = append(all, app+system)
		}
	}
	return slices.DeleteFunc(all, func(name string) bool { return name == "" })
}()
