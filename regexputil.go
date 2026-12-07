package minirehs

import (
	"errors"
	"regexp"
	"sync"

	regexp2 "github.com/VillanCh/go-pcre2-lite/regexp2"
)

// dualRegexp wraps Go's standard library RE2 engine as primary and falls back to
// VillanCh/go-pcre2-lite/regexp2 for PCRE2-only constructs (lookaround, backrefs).
type dualRegexp struct {
	raw  string
	once sync.Once
	re   *regexp.Regexp
	re2  *regexp2.Regexp
}

func newDualRegexp(raw string) *dualRegexp {
	return &dualRegexp{raw: raw}
}

func (d *dualRegexp) init() {
	if d == nil {
		return
	}
	d.once.Do(func() {
		if re, err := regexp.Compile(d.raw); err == nil {
			d.re = re
			return
		}
		if re2, err := regexp2.Compile(d.raw, regexp2.None); err == nil {
			d.re2 = re2
		}
	})
}

func (d *dualRegexp) CanUse() bool {
	if d == nil {
		return false
	}
	d.init()
	return d.re != nil || d.re2 != nil
}

func (d *dualRegexp) Match(b []byte) (bool, error) {
	if d == nil {
		return false, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.Match(b), nil
	}
	if d.re2 != nil {
		return d.re2.MatchString(string(b))
	}
	return false, errors.New("minirehs: no usable regexp")
}

func (d *dualRegexp) MatchString(s string) (bool, error) {
	if d == nil {
		return false, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.MatchString(s), nil
	}
	if d.re2 != nil {
		return d.re2.MatchString(s)
	}
	return false, errors.New("minirehs: no usable regexp")
}

func (d *dualRegexp) FindAllMatchIndex(s string) ([][]int, error) {
	if d == nil {
		return nil, errors.New("minirehs: dualRegexp is nil")
	}
	d.init()
	if d.re != nil {
		return d.re.FindAllStringIndex(s, -1), nil
	}
	if d.re2 == nil {
		return nil, errors.New("minirehs: no usable regexp")
	}
	matchRes, err := d.re2.FindStringMatch(s)
	if err != nil || matchRes == nil {
		return nil, err
	}
	offsets := make([]int, 0, len(s)+1)
	for byteIndex := range s {
		offsets = append(offsets, byteIndex)
	}
	offsets = append(offsets, len(s))
	toByte := func(i int) int {
		if i < 0 {
			return -1
		}
		if i >= len(offsets) {
			return len(s)
		}
		return offsets[i]
	}
	var results [][]int
	for matchRes != nil {
		results = append(results, []int{
			toByte(matchRes.Index),
			toByte(matchRes.Index + matchRes.Length),
		})
		matchRes, err = d.re2.FindNextMatch(matchRes)
		if err != nil {
			return results, err
		}
	}
	return results, nil
}
