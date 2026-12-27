// Package services names who is behind a host that other people's pages load
// from: "www.googletagmanager.com" is Google Tag Manager, which loads other
// code. The names are here so that a report can say in words what a list of
// hosts says only to somebody who knows them already.
//
// A list written by hand and carried in the binary, asked of nobody: which
// hosts a page loads from is not something to tell a lookup service. It holds
// services whose hosts say nothing of what they are and are met often. It is
// not the set of trackers, and a host it does not know is shown as one it
// does not know. An entry is a name and what the service is for, in its own
// maker's terms, and never whether using it is right.
package services

import "strings"

// Service is what a host belongs to.
type Service struct {
	// Name is what its maker calls it.
	Name string

	// Purpose is what a site uses it for, in one or two words.
	Purpose string
}

// The purposes, each used for more than one service.
const (
	advertising = "advertising"
	analytics   = "analytics"
	chat        = "chat"
	comments    = "comments"
	consent     = "cookie consent"
	errorsSeen  = "error reports"
	fonts       = "fonts"
	humanCheck  = "human check"
	marketing   = "marketing"
	payments    = "payments"
	recording   = "session recording"
	sharedCode  = "shared code"
	social      = "social media"
	tagManager  = "loads other tags"
	pageTests   = "page testing"
	video       = "video"
	maps        = "maps"
)

// byHost is each service by the domain its hosts are under. A domain covers
// itself and every name under it, and the longest one that fits is the one.
var byHost = map[string]Service{
	// Measuring visitors.
	"google-analytics.com":        {"Google Analytics", analytics},
	"analytics.google.com":        {"Google Analytics", analytics},
	"googletagmanager.com":        {"Google Tag Manager", tagManager},
	"cloudflareinsights.com":      {"Cloudflare Web Analytics", analytics},
	"plausible.io":                {"Plausible", analytics},
	"usefathom.com":               {"Fathom", analytics},
	"matomo.cloud":                {"Matomo", analytics},
	"umami.is":                    {"Umami", analytics},
	"simpleanalyticscdn.com":      {"Simple Analytics", analytics},
	"segment.com":                 {"Segment", analytics},
	"mxpnl.com":                   {"Mixpanel", analytics},
	"mixpanel.com":                {"Mixpanel", analytics},
	"amplitude.com":               {"Amplitude", analytics},
	"posthog.com":                 {"PostHog", analytics},
	"heapanalytics.com":           {"Heap", analytics},
	"statcounter.com":             {"Statcounter", analytics},
	"chartbeat.com":               {"Chartbeat", analytics},
	"scorecardresearch.com":       {"Comscore", analytics},
	"quantserve.com":              {"Quantcast", analytics},
	"stats.wp.com":                {"Jetpack Stats", analytics},
	"mc.yandex.ru":                {"Yandex Metrica", analytics},
	"mc.yandex.com":               {"Yandex Metrica", analytics},
	"yadro.ru":                    {"LiveInternet", analytics},
	"top-fwz1.mail.ru":            {"Top.Mail.Ru", analytics},
	"hotjar.com":                  {"Hotjar", recording},
	"hotjar.io":                   {"Hotjar", recording},
	"clarity.ms":                  {"Microsoft Clarity", recording},
	"fullstory.com":               {"FullStory", recording},
	"mouseflow.com":               {"Mouseflow", recording},
	"luckyorange.com":             {"Lucky Orange", recording},
	"smartlook.com":               {"Smartlook", recording},
	"logrocket.com":               {"LogRocket", recording},
	"logrocket.io":                {"LogRocket", recording},
	"crazyegg.com":                {"Crazy Egg", recording},
	"optimizely.com":              {"Optimizely", pageTests},
	"visualwebsiteoptimizer.com":  {"VWO", pageTests},
	"sentry.io":                   {"Sentry", errorsSeen},
	"sentry-cdn.com":              {"Sentry", errorsSeen},
	"newrelic.com":                {"New Relic", errorsSeen},
	"nr-data.net":                 {"New Relic", errorsSeen},
	"datadoghq-browser-agent.com": {"Datadog", errorsSeen},
	"bugsnag.com":                 {"BugSnag", errorsSeen},

	// Advertising.
	"doubleclick.net":       {"Google Ads", advertising},
	"googlesyndication.com": {"Google AdSense", advertising},
	"googleadservices.com":  {"Google Ads", advertising},
	"googletagservices.com": {"Google Ad Manager", advertising},
	"connect.facebook.net":  {"Meta", advertising},
	"ads-twitter.com":       {"X Ads", advertising},
	"analytics.twitter.com": {"X Ads", advertising},
	"snap.licdn.com":        {"LinkedIn Insight Tag", advertising},
	"ads.linkedin.com":      {"LinkedIn Ads", advertising},
	"analytics.tiktok.com":  {"TikTok Pixel", advertising},
	"bat.bing.com":          {"Microsoft Advertising", advertising},
	"ct.pinterest.com":      {"Pinterest Tag", advertising},
	"sc-static.net":         {"Snap Pixel", advertising},
	"redditstatic.com":      {"Reddit", advertising},
	"criteo.com":            {"Criteo", advertising},
	"criteo.net":            {"Criteo", advertising},
	"taboola.com":           {"Taboola", advertising},
	"outbrain.com":          {"Outbrain", advertising},
	"adroll.com":            {"AdRoll", advertising},
	"amazon-adsystem.com":   {"Amazon Ads", advertising},
	"an.yandex.ru":          {"Yandex Advertising", advertising},

	// Talking to visitors.
	"hs-scripts.com":   {"HubSpot", marketing},
	"hs-analytics.net": {"HubSpot", marketing},
	"hsforms.net":      {"HubSpot", marketing},
	"hsforms.com":      {"HubSpot", marketing},
	"klaviyo.com":      {"Klaviyo", marketing},
	"chimpstatic.com":  {"Mailchimp", marketing},
	"list-manage.com":  {"Mailchimp", marketing},
	"mktoresp.com":     {"Marketo", marketing},
	"marketo.net":      {"Marketo", marketing},
	"pardot.com":       {"Salesforce Pardot", marketing},
	"intercom.io":      {"Intercom", chat},
	"intercomcdn.com":  {"Intercom", chat},
	"tawk.to":          {"tawk.to", chat},
	"crisp.chat":       {"Crisp", chat},
	"zdassets.com":     {"Zendesk", chat},
	"zopim.com":        {"Zendesk Chat", chat},
	"driftt.com":       {"Drift", chat},
	"tidio.co":         {"Tidio", chat},
	"livechatinc.com":  {"LiveChat", chat},
	"jivosite.com":     {"JivoChat", chat},
	"disqus.com":       {"Disqus", comments},
	"cookielaw.org":    {"OneTrust", consent},
	"onetrust.com":     {"OneTrust", consent},
	"cookiebot.com":    {"Cookiebot", consent},
	"iubenda.com":      {"iubenda", consent},
	"usercentrics.eu":  {"Usercentrics", consent},

	// Things a page is built from.
	"fonts.googleapis.com": {"Google Fonts", fonts},
	"fonts.gstatic.com":    {"Google Fonts", fonts},
	"typekit.net":          {"Adobe Fonts", fonts},
	"fonts.bunny.net":      {"Bunny Fonts", fonts},
	"fontawesome.com":      {"Font Awesome", fonts},
	"ajax.googleapis.com":  {"Google Hosted Libraries", sharedCode},
	"cdn.jsdelivr.net":     {"jsDelivr", sharedCode},
	"unpkg.com":            {"UNPKG", sharedCode},
	"cdnjs.cloudflare.com": {"cdnjs", sharedCode},
	"code.jquery.com":      {"jQuery CDN", sharedCode},
	"bootstrapcdn.com":     {"BootstrapCDN", sharedCode},
	"cdn.tailwindcss.com":  {"Tailwind CSS", sharedCode},
	"esm.sh":               {"esm.sh", sharedCode},

	// Sold in 2024, and then served malicious code to the sites that loaded
	// it (CVE-2024-38526). internal/policy grades a page that still does.
	"polyfill.io": {"polyfill.io", "sold in 2024, and then served malicious code"},

	"js.stripe.com":             {"Stripe", payments},
	"paypal.com":                {"PayPal", payments},
	"paypalobjects.com":         {"PayPal", payments},
	"braintreegateway.com":      {"Braintree", payments},
	"klarna.com":                {"Klarna", payments},
	"adyen.com":                 {"Adyen", payments},
	"recaptcha.net":             {"reCAPTCHA", humanCheck},
	"hcaptcha.com":              {"hCaptcha", humanCheck},
	"challenges.cloudflare.com": {"Cloudflare Turnstile", humanCheck},
	"youtube.com":               {"YouTube", video},
	"youtube-nocookie.com":      {"YouTube", video},
	"ytimg.com":                 {"YouTube", video},
	"vimeo.com":                 {"Vimeo", video},
	"vimeocdn.com":              {"Vimeo", video},
	"wistia.com":                {"Wistia", video},
	"wistia.net":                {"Wistia", video},
	"maps.googleapis.com":       {"Google Maps", maps},
	"api-maps.yandex.ru":        {"Yandex Maps", maps},
	"openstreetmap.org":         {"OpenStreetMap", maps},
	"mapbox.com":                {"Mapbox", maps},
	"platform.twitter.com":      {"X", social},
	"facebook.com":              {"Facebook", social},
	"instagram.com":             {"Instagram", social},
	"platform.linkedin.com":     {"LinkedIn", social},
	"addtoany.com":              {"AddToAny", social},
	"sharethis.com":             {"ShareThis", social},
	"vk.com":                    {"VK", social},
}

// Of is the service a host belongs to, and false for one this list does not
// know. host is a name as a page's markup gives it, lowercased.
func Of(host string) (Service, bool) {
	for name := host; name != ""; {
		if s, ok := byHost[name]; ok {
			return s, true
		}
		_, rest, more := strings.Cut(name, ".")
		if !more {
			break
		}
		name = rest
	}
	return Service{}, false
}
