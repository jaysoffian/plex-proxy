package main

import (
	"net/url"
	"strings"
)

// documentedPrefixes are the path prefixes of Plex's published Media Server
// API (reference version 1.2.5, https://developer.plex.tv/pms/). Legacy
// surfaces that reference omits, such as /player, /system and /:/plugins, are
// where remotely exploitable flaws have clustered, and playback does not need
// them.
var documentedPrefixes = []string{
	"/:/eventsource",
	"/:/prefs",
	"/:/rate",
	"/:/scrobble",
	"/:/settings",
	"/:/timeline",
	"/:/unscrobble",
	"/:/websocket",
	"/activities",
	"/butler",
	"/downloadQueue",
	"/hubs",
	"/identity",
	"/library",
	"/livetv",
	"/log",
	"/media",
	"/music/:/transcode",
	"/myplex",
	"/photo/:/transcode",
	"/playQueues",
	"/playlists",
	"/security",
	"/services/ultrablur",
	"/status",
	"/updater",
	"/video/:/transcode",
}

// observedPrefixes are undocumented paths that real clients were seen to need.
// If a client refuses to play, check for a rejected path with:
//
//	$ grep 'reason=invalid_path' /var/log/plexproxy/access.log |
//	  sed 's/.*path=//; s/ status=.*//' | sort | uniq -c | sort -rn
var observedPrefixes = []string{
	"/:/websockets",      // the notification socket as Plex Web and Infuse request it
	"/service/ultrablur", // Plex for Apple TV requests /service/ultrablur/colors
}

func hasPathPrefix(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

// isKnownPath reports whether a request path belongs to the documented API or
// to the short list of extras clients need.
func isKnownPath(path string) bool {
	return path == "/" ||
		hasPathPrefix(path, documentedPrefixes) ||
		hasPathPrefix(path, observedPrefixes) ||
		strings.HasPrefix(path, "/tv.plex.providers.epg.") // per-device guide providers
}

// hasDotSegment reports whether an escaped request path holds a "." or ".."
// segment, written literally or percent-encoded, or hidden behind an encoded
// slash or backslash. isKnownPath matches prefixes, so such a path could name
// something outside them once Plex resolved it. A path that cannot be decoded
// is treated the same way.
func hasDotSegment(escapedPath string) bool {
	for raw := range strings.SplitSeq(escapedPath, "/") {
		segment, err := url.PathUnescape(raw)
		if err != nil {
			return true
		}
		for piece := range strings.FieldsFuncSeq(segment, func(r rune) bool { return r == '/' || r == '\\' }) {
			if piece == "." || piece == ".." {
				return true
			}
		}
	}
	return false
}
