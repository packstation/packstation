package legible

import "testing"

func TestText(t *testing.T) {
	for text, want := range map[string]struct{ some, all bool }{
		"":                   {false, false},
		" ":                  {false, false},
		"?":                  {true, true},
		"42":                 {true, true},
		"\U0001f44d":         {true, true},
		"\u2764\ufe0f":       {true, true},
		"e\u0301":            {true, true},
		"\u0301":             {false, false}, // a mark without a character
		"\u200b":             {false, false},
		"\u3164\u2800":       {false, false}, // a letter and a symbol without a picture
		"a\u3164":            {true, false},
		"a\u202eb":           {true, false},
		"a\nb":               {true, false},
		"\u0645\u06cc\u062e": {true, true},
	} {
		if got := Some(text); got != want.some {
			t.Errorf("%+q shows something: %t", text, got)
		}
		if got := All(text); got != want.all {
			t.Errorf("%+q shows all: %t", text, got)
		}
	}
}
