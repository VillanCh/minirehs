//go:build !cgo

package ragel

type cgoScratch struct{}

func (p *Program) hasC99Fast() bool { return false }
func (p *Program) initC99Fast()     {}
func (p *Program) freeC99Fast()     {}

func (p *Program) runC99RawFast(
	data []byte,
	i int,
	n int,
	half int,
	decLimit int,
	winStep int,
	nextWinEnd *int,
	collectMorph bool,
	roleLUT *[256]uint8,
	needQuoteBracket bool,
	opts StreamOptions,
	sc *Scratch,
	rawTrimAcc *trimAccum,
	prevRole *int,
	prevCase *uint8,
	utf8State *uint8,
	roundDepth *int,
	sqDepth *int,
	curlyDepth *int,
	bracketImb *int,
	rawMaxNest *int,
	repeatAdj *int,
	periodicAdj *int,
	tokenSwitches *int,
	caseFlips *int,
	alphaAdj *int,
) int {
	return i
}

func (p *Program) runC99TrackFast(_ []byte, cur, _ int, _ *Scratch, _ *trackRuntime) int {
	return cur
}
