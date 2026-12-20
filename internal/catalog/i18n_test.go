package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every site message needs a translation in every language.
func TestMessagesComplete(t *testing.T) {
	for _, lang := range languages[1:] {
		for k := range messages[languages[0]] {
			if _, ok := messages[lang][k]; !ok {
				t.Errorf("%s: no translation for %q", lang, k)
			}
		}
	}
}

func TestBuildPerLanguage(t *testing.T) {
	out := t.TempDir()
	if err := Build(filepath.Join("..", "..", "catalog"), out, "https://example.org"); err != nil {
		t.Fatal(err)
	}
	ko, err := os.ReadFile(filepath.Join(out, "ko", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<html lang="ko">`, tr("ko", "index.h1"), `hreflang="en" href="https://example.org/"`, `href="/" hreflang="en"`} {
		if !strings.Contains(string(ko), want) {
			t.Errorf("ko/index.html lacks %q", want)
		}
	}
	sm, _ := os.ReadFile(filepath.Join(out, "sitemap.xml"))
	if !strings.Contains(string(sm), "<loc>https://example.org/ko/</loc>") {
		t.Error("sitemap lacks the Korean home page")
	}
}
