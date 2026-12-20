package catalog

import (
	"fmt"

	"github.com/geniuskey/openguard/internal/pipeline"
)

// Languages of the catalog site. The first is the default and is served at
// the site root; every other language is served under /<code>/.
//
// Only the site's own words are translated. What comes from a report
// (check titles, findings, policy reasons, limitations) is shown as the
// report wrote it, in English, and the translated pages say so.
var languages = []string{"en", "ko"}

// prefix is the path of a language's pages below the site root.
func prefix(lang string) string {
	if lang == languages[0] {
		return ""
	}
	return lang + "/"
}

var messages = map[string]map[string]string{
	"en": {
		"lang.name":        "English",
		"site.title":       "OpenGuard Catalog",
		"site.description": "Pinned, analysed and rebuilt open-source binaries, each with the full record of what was checked, changed and observed.",
		"nav.builds":       "Builds",
		"nav.how":          "How it works",
		"doc.how":          "how-it-works.md",
		"nav.source":       "Source",
		"nav.releases":     "Releases",
		"foot.disclaimer":  "OpenGuard records how a specific file was analysed, changed and built, and what remains unknown. Nothing here certifies software as safe or free of vulnerabilities, and profiles are not security grades. Builds listed here are not official releases of the upstream projects.",
		"foot.static":      "Static page: no scripts, no external resources, no tracking. Generated %s.",

		"index.title":     "Catalog",
		"index.eyebrow":   "Inspect before you trust. Harden before you distribute.",
		"index.h1":        "Open-source builds you can check, not just trust",
		"index.lede":      "Each build here is one pinned upstream version, rebuilt from source with a small reviewed patch set, and run side by side with the original in isolated environments. Every check, change and observation is published with it — including what could not be checked.",
		"step.pin":        "Pin",
		"step.pin.d":      "exact tag, commit and file hashes",
		"step.analyse":    "Analyse",
		"step.analyse.d":  "source, dependencies and the released binary",
		"step.rebuild":    "Patch & rebuild",
		"step.rebuild.d":  "per profile, from source, with no network",
		"step.observe":    "Observe",
		"step.observe.d":  "original and build, in sandboxes and VMs",
		"step.review":     "Review",
		"step.review.d":   "a person signs off before any download is linked",
		"index.how":       "How OpenGuard decides what to build, change and publish →",
		"index.builds":    "Builds",
		"index.upstream":  "Upstream",
		"index.commit":    "commit",
		"index.release":   "Get the release",
		"col.platform":    "Platform",
		"col.status":      "Status",
		"col.gate":        "Gate",
		"col.checks":      "Checks",
		"col.analysed":    "Analysed",
		"col.rereview":    "Re-review",
		"index.overdue":   "overdue %s",
		"index.report":    "Report →",
		"index.empty":     "No records yet.",
		"note.approved.h": "What “approved” means",
		"note.approved":   "A person read the report, the patches, the licences and the use of names, and recorded a decision. Binaries are linked only after that. It is not a certificate of safety.",
		"note.official.h": "Not official releases",
		"note.official":   "These are modified builds, named and marked as such. Use the upstream project for its official releases and support.",
		"note.machine.h":  "Machine-readable",
		"note.machine.a":  "Everything on these pages is in",
		"note.machine.b":  ", and each build links its raw",
		"note.machine.c":  "and",
		"note.machine.d":  ".",

		"entry.not_official": "%s, not an official %s release",
		"entry.gate":         "gate: %s",
		"entry.overdue":      "re-review overdue since %s",
		"entry.due":          "re-review due %s",
		"entry.why":          "Why the gate is %s (%d)",
		"entry.download":     "Download",
		"entry.release":      "release %s",
		"entry.sha":          "sha256 of the program",
		"entry.nobin":        "No binary is published for this entry.",
		"entry.nobin.d":      "Binaries are linked only after a recorded human review of the report, the patches, the licences and the use of names.",
		"stat.policies":      "policy items applied",
		"stat.expectations":  "network expectations held",
		"stat.environments":  "environments observed",
		"stat.checks":        "checks recorded",
		"toc.usage":          "Usage",
		"toc.changes":        "Changes",
		"toc.comparison":     "Original vs. build",
		"toc.environments":   "Environments",
		"toc.network":        "Network",
		"toc.checks":         "Checks",
		"toc.facts":          "Facts & files",
		"toc.limitations":    "Limitations",
		"entry.report_lang":  "",
		"h.changes":          "What this build changes",
		"col.id":             "ID",
		"col.item":           "Item",
		"col.static":         "Static",
		"col.dynamic":        "Dynamic",
		"entry.impact":       "Impact:",
		"h.constraints":      "Constraints",
		"h.comparison":       "Original vs. this build",
		"entry.changed":      "Highlighted rows differ between the upstream release and this build.",
		"col.aspect":         "Aspect",
		"col.original":       "Original",
		"col.build":          "This build",
		"h.environments":     "Where it was run",
		"col.environment":    "Environment",
		"col.kind":           "Kind",
		"col.subjects":       "Subjects",
		"entry.primary":      " — primary: the upstream build was observed here too",
		"entry.noenv":        "No environment information in this record.",
		"h.network":          "Network expectations",
		"col.expectation":    "Expectation",
		"col.subject":        "Subject",
		"col.attempts":       "Attempts",
		"h.checks":           "Checks",
		"col.check":          "Check",
		"col.result":         "Result",
		"col.severity":       "Severity",
		"col.summary":        "Summary",
		"h.facts":            "Facts & files",
		"fact.name":          "Build name",
		"fact.name.v":        "%s (not an official %s release)",
		"fact.upstream":      "Upstream",
		"fact.tag":           "tag",
		"fact.commit":        "commit",
		"fact.sig":           "tag signature: %s",
		"fact.licence":       "Licence",
		"fact.build":         "This build",
		"fact.shipped":       "Shipped with it",
		"fact.asset":         "Upstream asset",
		"fact.bytes":         "%d bytes",
		"fact.analysed":      "Analysed",
		"fact.run":           "run",
		"fact.reports":       "Reports",
		"h.limitations":      "Limitations",
		"h.history":          "History",
		"history.line":       "%s, gate %s",
		"notfound":           "Not found",

		"status.review_pending": "Review pending — no binary published",
		"status.approved":       "Reviewed and approved",
		"status.rejected":       "Rejected",
		"status.revoked":        "REVOKED — do not use",
		"status.superseded":     "Superseded",
	},
	"ko": {
		"lang.name":        "한국어",
		"site.title":       "OpenGuard 카탈로그",
		"site.description": "버전을 고정해 분석하고 소스에서 다시 빌드한 오픈소스 바이너리. 무엇을 검사하고 바꾸고 관찰했는지 전부 함께 공개합니다.",
		"nav.builds":       "빌드",
		"nav.how":          "동작 기준",
		"doc.how":          "how-it-works.ko.md",
		"nav.source":       "소스",
		"nav.releases":     "릴리스",
		"foot.disclaimer":  "OpenGuard는 특정 파일을 어떻게 분석·수정·빌드했는지, 그리고 무엇이 아직 확인되지 않았는지를 기록합니다. 이 사이트의 어떤 내용도 소프트웨어가 안전하거나 취약점이 없다고 인증하지 않으며, 프로파일은 보안 등급이 아닙니다. 여기 실린 빌드는 원 프로젝트의 공식 릴리스가 아닙니다.",
		"foot.static":      "정적 페이지: 스크립트, 외부 리소스, 추적 없음. 생성 시각 %s.",

		"index.title":     "카탈로그",
		"index.eyebrow":   "믿기 전에 확인하고, 배포하기 전에 단단하게.",
		"index.h1":        "믿기만 하는 대신 직접 확인할 수 있는 오픈소스 빌드",
		"index.lede":      "여기 있는 빌드는 각각 upstream의 한 버전을 고정하고, 검토를 거친 작은 패치만 적용해 소스에서 다시 빌드한 것입니다. 격리된 환경에서 원본과 나란히 실행해 비교했고, 모든 검사·변경·관찰 결과를 함께 공개합니다. 검사하지 못한 것도 적어 둡니다.",
		"step.pin":        "고정",
		"step.pin.d":      "정확한 태그, commit, 파일 해시",
		"step.analyse":    "분석",
		"step.analyse.d":  "소스, 의존성, 배포된 바이너리",
		"step.rebuild":    "패치·재빌드",
		"step.rebuild.d":  "프로파일별로, 소스에서, 네트워크 없이",
		"step.observe":    "관찰",
		"step.observe.d":  "원본과 빌드를 샌드박스와 VM에서",
		"step.review":     "검토",
		"step.review.d":   "사람이 승인해야 다운로드 링크가 붙음",
		"index.how":       "OpenGuard가 무엇을 빌드하고 바꾸고 공개하는지, 그 기준 →",
		"index.builds":    "빌드",
		"index.upstream":  "Upstream",
		"index.commit":    "commit",
		"index.release":   "릴리스 받기",
		"col.platform":    "플랫폼",
		"col.status":      "상태",
		"col.gate":        "게이트",
		"col.checks":      "검사",
		"col.analysed":    "분석일",
		"col.rereview":    "재검토",
		"index.overdue":   "기한 지남 %s",
		"index.report":    "보고서 →",
		"index.empty":     "아직 기록이 없습니다.",
		"note.approved.h": "“승인”의 의미",
		"note.approved":   "사람이 보고서, 패치, 라이선스, 이름 사용을 읽고 결정을 기록했다는 뜻입니다. 바이너리 링크는 그 뒤에만 붙습니다. 안전 인증이 아닙니다.",
		"note.official.h": "공식 릴리스가 아님",
		"note.official":   "수정된 빌드이며, 이름과 표시로 그 사실을 밝힙니다. 공식 릴리스와 지원은 원 프로젝트를 이용하세요.",
		"note.machine.h":  "기계 판독용 데이터",
		"note.machine.a":  "이 페이지의 모든 내용은",
		"note.machine.b":  "에 있고, 빌드마다 원본",
		"note.machine.c":  "및",
		"note.machine.d":  "링크가 있습니다.",

		"entry.not_official": "%s, %s 공식 릴리스 아님",
		"entry.gate":         "게이트: %s",
		"entry.overdue":      "재검토 기한 %s 지남",
		"entry.due":          "재검토 기한 %s",
		"entry.why":          "게이트가 %s인 이유 (%d)",
		"entry.download":     "다운로드",
		"entry.release":      "릴리스 %s",
		"entry.sha":          "프로그램의 sha256",
		"entry.nobin":        "이 항목에는 공개된 바이너리가 없습니다.",
		"entry.nobin.d":      "바이너리 링크는 사람이 보고서, 패치, 라이선스, 이름 사용을 검토하고 그 기록을 남긴 뒤에만 붙습니다.",
		"stat.policies":      "적용된 정책 항목",
		"stat.expectations":  "지켜진 네트워크 기대값",
		"stat.environments":  "관찰한 환경",
		"stat.checks":        "기록된 검사",
		"toc.usage":          "사용법",
		"toc.changes":        "변경 사항",
		"toc.comparison":     "원본 대 빌드",
		"toc.environments":   "실행 환경",
		"toc.network":        "네트워크",
		"toc.checks":         "검사",
		"toc.facts":          "정보·파일",
		"toc.limitations":    "한계",
		"entry.report_lang":  "표 안의 항목 설명, 검사 결과, 한계는 보고서 원문(영어)을 그대로 보여 줍니다. 상태 값만 번역했습니다.",
		"h.changes":          "이 빌드가 바꾸는 것",
		"col.id":             "ID",
		"col.item":           "항목",
		"col.static":         "정적 검증",
		"col.dynamic":        "동적 검증",
		"entry.impact":       "영향:",
		"h.constraints":      "제약",
		"h.comparison":       "원본과 이 빌드 비교",
		"entry.changed":      "강조된 행은 upstream 릴리스와 이 빌드가 다른 부분입니다.",
		"col.aspect":         "측면",
		"col.original":       "원본",
		"col.build":          "이 빌드",
		"h.environments":     "실행한 환경",
		"col.environment":    "환경",
		"col.kind":           "종류",
		"col.subjects":       "대상",
		"entry.primary":      " — 기준 환경: upstream 빌드도 여기서 관찰함",
		"entry.noenv":        "이 기록에는 환경 정보가 없습니다.",
		"h.network":          "네트워크 기대값",
		"col.expectation":    "기대값",
		"col.subject":        "대상",
		"col.attempts":       "시도",
		"h.checks":           "검사",
		"col.check":          "검사",
		"col.result":         "결과",
		"col.severity":       "심각도",
		"col.summary":        "요약",
		"h.facts":            "정보·파일",
		"fact.name":          "빌드 이름",
		"fact.name.v":        "%s (%s 공식 릴리스 아님)",
		"fact.upstream":      "Upstream",
		"fact.tag":           "태그",
		"fact.commit":        "commit",
		"fact.sig":           "태그 서명: %s",
		"fact.licence":       "라이선스",
		"fact.build":         "이 빌드",
		"fact.shipped":       "함께 배포",
		"fact.asset":         "Upstream 파일",
		"fact.bytes":         "%d 바이트",
		"fact.analysed":      "분석",
		"fact.run":           "실행",
		"fact.reports":       "보고서",
		"h.limitations":      "한계",
		"h.history":          "이력",
		"history.line":       "%s, 게이트 %s",
		"notfound":           "페이지를 찾을 수 없습니다",

		"status.review_pending": "검토 대기 — 바이너리 미공개",
		"status.approved":       "검토 후 승인됨",
		"status.rejected":       "거부됨",
		"status.revoked":        "철회됨 — 사용하지 마세요",
		"status.superseded":     "새 실행으로 대체됨",

		// Values from reports, shown as badges.
		"term.hold":             "보류(hold)",
		"term.ready_for_review": "검토 가능(ready_for_review)",
		"term.applied":          "적용",
		"term.not_applied":      "미적용",
		"term.not_verified":     "미검증",
		"term.failed":           "실패",
		"term.exception":        "예외",
		"term.held":             "지켜짐",
		"term.violated":         "위반",
		"term.observed":         "관찰함",
		"term.not_run":          "실행 안 함",
		"term.detected":         "탐지",
		"term.not_detected":     "미탐지",
		"term.not_applicable":   "해당 없음",

		// Fixed engine text in every report.
		"disclaimer." + pipeline.Disclaimer: "이 보고서는 무엇을 어떻게 검사했고 무엇을 찾았는지를 기록합니다. 소프트웨어가 안전하다거나, 악성코드·취약점이 없다거나, 정보가 새지 않는다거나, 어떤 조직의 사용에 적합하다고 인증하지 않습니다. \"미탐지(not detected)\"는 검사를 수행했지만 아무것도 찾지 못했다는 뜻이며 보증이 아닙니다. 프로파일은 공식 보안 등급이 아닙니다.",
	},
}

// tr returns the message of a key in a language, falling back to the
// default language and then to the key itself.
func tr(lang, key string) string {
	if m, ok := messages[lang][key]; ok {
		return m
	}
	if m, ok := messages[languages[0]][key]; ok {
		return m
	}
	return key
}

// term translates a value that comes from a report (a status, a result).
// Values without a translation are shown as they are.
func term(lang string, v any) string {
	s := fmt.Sprint(v)
	if m, ok := messages[lang]["term."+s]; ok {
		return m
	}
	return s
}

func langFuncs(lang string) map[string]any {
	return map[string]any{
		"t":    func(key string) string { return tr(lang, key) },
		"tf":   func(key string, a ...any) string { return fmt.Sprintf(tr(lang, key), a...) },
		"term": func(v any) string { return term(lang, v) },
		"statusLabel": func(s string) string {
			if _, ok := messages[languages[0]]["status."+s]; ok {
				return tr(lang, "status."+s)
			}
			return s
		},
		"disclaimer": func(s string) string {
			if m, ok := messages[lang]["disclaimer."+s]; ok {
				return m
			}
			return s
		},
	}
}
