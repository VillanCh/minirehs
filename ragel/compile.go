package ragel

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/yaklang/minirehs"
)

type patternKey struct {
	expr  string
	flags minirehs.Flag
}

type patternMeta struct {
	catMask      uint16
	primaryCat   uint8 // 0 = none, else CategoryID + 1
	gOp          gateOp
	gFlag        ContextFlag
	entryStart   uint32
	entryEnd     uint32
	advanceStart uint32
	advanceEnd   uint32
}

type entryEdge struct {
	chainID ChainID
}

type advanceEdge struct {
	chainID ChainID
	stepIdx uint8 // target step index k in [1 .. totalSteps-1]
	maxGap  int32 // max allowed match.From - prevTo (0 = unlimited)
}

type compiledStep struct {
	pids     []minirehs.PatternID
	maxGap   int32 // applies when transitioning from step k-1 -> k
	optional bool
}

// Program is an immutable, thread-safe compiled operator-chain automaton backed by
// a single minirehs.Database and flat pointer-free CSR transition tables.
type Program struct {
	db            minirehs.Database
	numPatterns   int
	numChains     int
	chainNames    []string
	chainGroups   []CategoryID
	totalSteps    []uint8
	invTotalSteps []float32

	// Flat CSR layout for active per-chain step tracking in Scratch:
	// step slot for (chain m, step k) is at chainStepBase[m] + uint32(k).
	chainStepBase  []uint32
	totalStepSlots int
	// Bitmask (up to 32 steps per chain) indicating which step indices are optional (epsilon-skip).
	chainOptMask []uint32

	patMeta      []patternMeta
	entryTable   []entryEdge
	advanceTable []advanceEdge
}

// NumPatterns returns the number of unique deduplicated patterns compiled into minirehs.Database.
func (p *Program) NumPatterns() int { return p.numPatterns }

// NumChains returns the number of registered operator rule chains.
func (p *Program) NumChains() int { return p.numChains }

// ChainName returns the human-readable name of ChainID.
func (p *Program) ChainName(id ChainID) string {
	if int(id) < len(p.chainNames) {
		return p.chainNames[id]
	}
	return ""
}

// ChainGroup returns the primary CategoryID associated with ChainID.
func (p *Program) ChainGroup(id ChainID) CategoryID {
	if int(id) < len(p.chainGroups) {
		return p.chainGroups[id]
	}
	return 0
}

// TotalSteps returns the number of progression checkpoints L_m in ChainID.
func (p *Program) TotalSteps(id ChainID) int {
	if int(id) < len(p.totalSteps) {
		return int(p.totalSteps[id])
	}
	return 0
}

// Info returns the underlying minirehs.DatabaseInfo (SIMD status, backend tier, literal stats).
func (p *Program) Info() minirehs.DatabaseInfo {
	if p.db == nil {
		return minirehs.DatabaseInfo{}
	}
	return p.db.Info()
}

// Close releases the underlying native minirehs.Database resources.
func (p *Program) Close() error {
	if p.db != nil {
		return p.db.Close()
	}
	return nil
}

type compilerState struct {
	internMap map[patternKey]minirehs.PatternID
	patterns  []minirehs.Pattern
	metas     []patternMeta
}

func (cs *compilerState) intern(expr string, flags minirehs.Flag, cat int, gOp gateOp, gFlag ContextFlag) (minirehs.PatternID, error) {
	if expr == "" {
		return 0, errors.New("ragel: empty pattern expression")
	}
	key := patternKey{expr: expr, flags: flags}
	pid, ok := cs.internMap[key]
	if !ok {
		pid = minirehs.PatternID(len(cs.patterns))
		cs.internMap[key] = pid
		cs.patterns = append(cs.patterns, minirehs.Pattern{
			ID:    pid,
			Expr:  expr,
			Flags: flags,
		})
		cs.metas = append(cs.metas, patternMeta{})
	}
	m := &cs.metas[pid]
	if cat >= 0 && cat < MaxCategories {
		m.catMask |= 1 << uint(cat)
		if m.primaryCat == 0 {
			m.primaryCat = uint8(cat) + 1
		}
	}
	if gOp != gateNone {
		m.gOp = gOp
		m.gFlag |= gFlag
	}
	return pid, nil
}

// Compile executes the 3-pass compiler:
//   - Pass 1: Cross-chain atomic operator canonicalization, prefix factoring, & hash-consing interning
//   - Pass 2: Local step-free sub-graph regex fusion (Gap <= MaxLocalFusionGap)
//   - Pass 3: Shared-first-entry flat CSR progression automaton + minirehs.Database compilation
func (b *Builder) Compile(opts ...minirehs.Option) (*Program, error) {
	if len(b.chains) == 0 && len(b.gates) == 0 {
		return nil, errors.New("ragel.Compile: builder has no chains or gates")
	}
	cs := &compilerState{
		internMap: make(map[patternKey]minirehs.PatternID, 128),
	}

	// Compile context gate triggers into the same shared pattern pool
	for _, g := range b.gates {
		pids, err := cs.compileTriggerSet(g.expr, -1, g.op, g.flag)
		if err != nil {
			return nil, fmt.Errorf("ragel.Compile gate(flag=0x%x): %w", g.flag, err)
		}
		if len(pids) == 0 {
			return nil, fmt.Errorf("ragel.Compile gate(flag=0x%x): produced 0 patterns", g.flag)
		}
	}

	numChains := len(b.chains)
	allSteps := make([][]compiledStep, numChains)
	chainNames := make([]string, numChains)
	chainGroups := make([]CategoryID, numChains)
	totalSteps := make([]uint8, numChains)
	invTotalSteps := make([]float32, numChains)
	chainStepBase := make([]uint32, numChains)
	chainOptMask := make([]uint32, numChains)
	totalSlots := 0

	for ci, ch := range b.chains {
		chainNames[ci] = ch.name
		chainGroups[ci] = ch.group
		steps, err := cs.expandChainSteps(ch.steps)
		if err != nil {
			return nil, fmt.Errorf("ragel.Compile chain %q: %w", ch.name, err)
		}
		if len(steps) == 0 {
			return nil, fmt.Errorf("ragel.Compile chain %q has 0 executable steps", ch.name)
		}
		if len(steps) > 31 {
			return nil, fmt.Errorf("ragel.Compile chain %q exceeds 31 steps (%d)", ch.name, len(steps))
		}
		allSteps[ci] = steps
		L := len(steps)
		totalSteps[ci] = uint8(L)
		invTotalSteps[ci] = 1.0 / float32(L)
		chainStepBase[ci] = uint32(totalSlots)
		totalSlots += L

		var optMask uint32
		for si, st := range steps {
			if st.optional {
				optMask |= 1 << uint(si)
			}
		}
		chainOptMask[ci] = optMask
	}

	// Pass 3: Build flat CSR entryTable (step 0) and advanceTable (steps 1..L-1) per PatternID
	numPats := len(cs.patterns)
	perPatEntries := make([][]entryEdge, numPats)
	perPatAdvances := make([][]advanceEdge, numPats)

	for ci, steps := range allSteps {
		cid := ChainID(ci)
		// Step 0 triggers (plus if step 0..k-1 are optional, step k can also act as an initial entry!)
		for si := 0; si < len(steps); si++ {
			if si == 0 {
				for _, pid := range steps[0].pids {
					perPatEntries[pid] = appendUniqueEntry(perPatEntries[pid], entryEdge{chainID: cid})
				}
			} else {
				for _, pid := range steps[si].pids {
					perPatAdvances[pid] = append(perPatAdvances[pid], advanceEdge{
						chainID: cid,
						stepIdx: uint8(si),
						maxGap:  steps[si].maxGap,
					})
				}
			}
		}
	}

	var entryTable []entryEdge
	var advanceTable []advanceEdge
	for pid := 0; pid < numPats; pid++ {
		ents := perPatEntries[pid]
		advs := perPatAdvances[pid]
		// Sort advance edges by descending stepIdx so a single token match advances
		// deeper active prefixes before shallower prefixes of the same chain!
		sort.Slice(advs, func(i, j int) bool {
			if advs[i].chainID != advs[j].chainID {
				return advs[i].chainID < advs[j].chainID
			}
			return advs[i].stepIdx > advs[j].stepIdx
		})
		cs.metas[pid].entryStart = uint32(len(entryTable))
		entryTable = append(entryTable, ents...)
		cs.metas[pid].entryEnd = uint32(len(entryTable))

		cs.metas[pid].advanceStart = uint32(len(advanceTable))
		advanceTable = append(advanceTable, advs...)
		cs.metas[pid].advanceEnd = uint32(len(advanceTable))
	}

	// Compile unified minirehs.Database: default to BackendMVS (C99 Glushkov + Teddy SIMD, 0-alloc scan)
	// and always force WithReportLocation(true) so [From, To) byte spans are reported.
	compileOpts := make([]minirehs.Option, 0, len(opts)+2)
	compileOpts = append(compileOpts, minirehs.WithBackend(minirehs.BackendMVS))
	compileOpts = append(compileOpts, opts...)
	compileOpts = append(compileOpts, minirehs.WithReportLocation(true))

	db, err := minirehs.Compile(cs.patterns, compileOpts...)
	if err != nil {
		return nil, err
	}

	return &Program{
		db:             db,
		numPatterns:    numPats,
		numChains:      numChains,
		chainNames:     chainNames,
		chainGroups:    chainGroups,
		totalSteps:     totalSteps,
		invTotalSteps:  invTotalSteps,
		chainStepBase:  chainStepBase,
		totalStepSlots: totalSlots,
		chainOptMask:   chainOptMask,
		patMeta:        cs.metas,
		entryTable:     entryTable,
		advanceTable:   advanceTable,
	}, nil
}

func appendUniqueEntry(slice []entryEdge, edge entryEdge) []entryEdge {
	for _, e := range slice {
		if e.chainID == edge.chainID {
			return slice
		}
	}
	return append(slice, edge)
}

// expandChainSteps flattens top-level items of a Chain into an ordered slice of checkpoints.
func (cs *compilerState) expandChainSteps(items []Expr) ([]compiledStep, error) {
	var rawItems []Expr
	flattenTopSeq(items, &rawItems)

	var out []compiledStep
	pendingGap := int32(DefaultMaxGap)
	hasExplicitGap := false

	for _, it := range rawItems {
		if g, ok := it.(*gapCombExpr); ok {
			pendingGap = int32(g.maxBytes)
			hasExplicitGap = true
			continue
		}
		isOpt := false
		target := it
		if st, ok := target.(*stepCombExpr); ok {
			target = st.inner
		}
		if op, ok := target.(*optCombExpr); ok {
			isOpt = true
			target = op.inner
			if st, ok := target.(*stepCombExpr); ok {
				target = st.inner
			}
		}

		pids, err := cs.compileTriggerSet(target, -1, gateNone, 0)
		if err != nil {
			return nil, err
		}
		if len(pids) == 0 {
			continue
		}
		gap := pendingGap
		if len(out) == 0 && !hasExplicitGap {
			gap = 0
		}
		out = append(out, compiledStep{
			pids:     pids,
			maxGap:   gap,
			optional: isOpt,
		})
		pendingGap = DefaultMaxGap
		hasExplicitGap = false
	}
	return out, nil
}

// flattenTopSeq unwraps nested Seq expressions ONLY when they contain explicit Step/Gap boundaries
// that cannot be locally fused into a single regex in Pass 2.
func flattenTopSeq(items []Expr, dst *[]Expr) {
	for _, it := range items {
		if it == nil {
			continue
		}
		if seq, ok := it.(*seqCombExpr); ok {
			if containsStepNode(seq) || !canFuseSeqRegex(seq) {
				flattenTopSeq(seq.items, dst)
				continue
			}
		}
		*dst = append(*dst, it)
	}
}

func containsStepNode(e Expr) bool {
	switch x := e.(type) {
	case *stepCombExpr:
		return true
	case *catWrapExpr:
		return containsStepNode(x.inner)
	case *optCombExpr:
		return containsStepNode(x.inner)
	case *seqCombExpr:
		for _, it := range x.items {
			if containsStepNode(it) {
				return true
			}
		}
	case *altCombExpr:
		for _, br := range x.branches {
			if containsStepNode(br) {
				return true
			}
		}
	}
	return false
}

// compileTriggerSet compiles a single checkpoint expression into one or more shared PatternIDs.
// Note: Alt(b1, b2, ...) expands into the union of PatternIDs for b1, b2, ... so atomic operators
// shared across multiple chains are compiled only ONCE in minirehs.Database!
func (cs *compilerState) compileTriggerSet(e Expr, inheritedCat int, gOp gateOp, gFlag ContextFlag) ([]minirehs.PatternID, error) {
	if e == nil {
		return nil, nil
	}
	switch x := e.(type) {
	case *catWrapExpr:
		return cs.compileTriggerSet(x.inner, int(x.cat), gOp, gFlag)
	case *stepCombExpr:
		return cs.compileTriggerSet(x.inner, inheritedCat, gOp, gFlag)
	case *altCombExpr:
		var out []minirehs.PatternID
		seen := make(map[minirehs.PatternID]bool, len(x.branches))
		for _, br := range x.branches {
			sub, err := cs.compileTriggerSet(br, inheritedCat, gOp, gFlag)
			if err != nil {
				return nil, err
			}
			for _, pid := range sub {
				if !seen[pid] {
					seen[pid] = true
					out = append(out, pid)
				}
			}
		}
		return out, nil
	case *litAtomExpr:
		expr, err := buildFactoredLiteralRegex(x.lits)
		if err != nil {
			return nil, err
		}
		var fl minirehs.Flag
		if x.caseless {
			fl |= minirehs.FlagCaseless
		}
		pid, err := cs.intern(expr, fl, inheritedCat, gOp, gFlag)
		if err != nil {
			return nil, err
		}
		return []minirehs.PatternID{pid}, nil
	case *regexAtomExpr:
		pid, err := cs.intern(x.expr, x.flags, inheritedCat, gOp, gFlag)
		if err != nil {
			return nil, err
		}
		return []minirehs.PatternID{pid}, nil
	case *seqCombExpr:
		// Pass 2: Local step-free sub-graph regex fusion!
		fused, fl, fusedCat, ok := fuseSubgraphRegex(x, inheritedCat)
		if !ok {
			return nil, errors.New("ragel: unfusible Seq inside single step (wrap inner items with Step or keep Gap <= 48)")
		}
		pid, err := cs.intern(fused, fl, fusedCat, gOp, gFlag)
		if err != nil {
			return nil, err
		}
		return []minirehs.PatternID{pid}, nil
	default:
		return nil, fmt.Errorf("ragel: unsupported checkpoint expression %T", e)
	}
}

func canFuseSeqRegex(seq *seqCombExpr) bool {
	_, _, _, ok := fuseSubgraphRegex(seq, -1)
	return ok
}

// fuseSubgraphRegex fuses a step-free local Seq / Opt / Alt / Lit / Re subtree with
// bounded gaps (<= MaxLocalFusionGap) and compatible RE2 syntax into a single non-nullable regex.
func fuseSubgraphRegex(e Expr, inheritedCat int) (expr string, flags minirehs.Flag, outCat int, ok bool) {
	outCat = inheritedCat
	var haveFlags bool

	mergeFlags := func(f minirehs.Flag) bool {
		if !haveFlags {
			flags = f
			haveFlags = true
			return true
		}
		return flags == f
	}

	var render func(node Expr) (string, bool)
	render = func(node Expr) (string, bool) {
		switch n := node.(type) {
		case *catWrapExpr:
			if outCat < 0 {
				outCat = int(n.cat)
			}
			return render(n.inner)
		case *litAtomExpr:
			rx, err := buildFactoredLiteralRegex(n.lits)
			if err != nil {
				return "", false
			}
			var fl minirehs.Flag
			if n.caseless {
				fl |= minirehs.FlagCaseless
			}
			if !mergeFlags(fl) {
				return "", false
			}
			return rx, true
		case *regexAtomExpr:
			if _, err := syntax.Parse(n.expr, syntax.Perl); err != nil {
				return "", false // Do not fuse PCRE2-only lookaround/backref constructs
			}
			if !mergeFlags(n.flags) {
				return "", false
			}
			return "(?:" + n.expr + ")", true
		case *optCombExpr:
			inner, ok := render(n.inner)
			if !ok {
				return "", false
			}
			return "(?:" + inner + ")?", true
		case *altCombExpr:
			if len(n.branches) == 0 {
				return "", false
			}
			parts := make([]string, 0, len(n.branches))
			for _, br := range n.branches {
				s, ok := render(br)
				if !ok {
					return "", false
				}
				parts = append(parts, s)
			}
			return "(?:" + strings.Join(parts, "|") + ")", true
		case *seqCombExpr:
			if len(n.items) == 0 {
				return "", false
			}
			var sb strings.Builder
			sb.WriteString("(?:")
			nonOptAtoms := 0
			for _, it := range n.items {
				if g, isGap := it.(*gapCombExpr); isGap {
					if g.maxBytes <= 0 || g.maxBytes > MaxLocalFusionGap {
						return "", false
					}
					fmt.Fprintf(&sb, `[ -~\t\r\n]{0,%d}`, g.maxBytes)
					continue
				}
				_, isOpt := it.(*optCombExpr)
				part, ok := render(it)
				if !ok {
					return "", false
				}
				if !isOpt {
					nonOptAtoms++
				}
				sb.WriteString(part)
			}
			if nonOptAtoms == 0 {
				return "", false // Avoid nullable root patterns
			}
			sb.WriteByte(')')
			return sb.String(), true
		default:
			return "", false
		}
	}

	res, ok := render(e)
	if !ok {
		return "", 0, -1, false
	}
	if _, err := syntax.Parse(res, syntax.Perl); err != nil {
		return "", 0, -1, false
	}
	return res, flags, outCat, true
}

// buildFactoredLiteralRegex normalizes a literal list into a deduplicated, prefix-factored
// minimal non-capturing RE2 expression so minirehs's Teddy SIMD prefilter extracts clean anchors.
func buildFactoredLiteralRegex(rawLits []string) (string, error) {
	seen := make(map[string]bool, len(rawLits))
	lits := make([]string, 0, len(rawLits))
	for _, s := range rawLits {
		if s == "" {
			continue
		}
		if !seen[s] {
			seen[s] = true
			lits = append(lits, s)
		}
	}
	if len(lits) == 0 {
		return "", errors.New("ragel: empty literal set")
	}
	if len(lits) == 1 {
		return regexp.QuoteMeta(lits[0]), nil
	}
	sort.Strings(lits)
	return factorSortedLits(lits), nil
}

func factorSortedLits(lits []string) string {
	if len(lits) == 1 {
		return regexp.QuoteMeta(lits[0])
	}
	// Group adjacent sorted literals sharing at least a 2-byte common prefix
	var branches []string
	i := 0
	for i < len(lits) {
		j := i + 1
		for j < len(lits) && commonPrefixLen(lits[i], lits[j]) >= 2 {
			j++
		}
		if j-i == 1 {
			branches = append(branches, regexp.QuoteMeta(lits[i]))
			i++
			continue
		}
		lcp := len(lits[i])
		for k := i + 1; k < j; k++ {
			if p := commonPrefixLen(lits[i], lits[k]); p < lcp {
				lcp = p
			}
		}
		prefix := regexp.QuoteMeta(lits[i][:lcp])
		var suffixes []string
		hasEmptySuffix := false
		for k := i; k < j; k++ {
			rem := lits[k][lcp:]
			if rem == "" {
				hasEmptySuffix = true
			} else {
				suffixes = append(suffixes, rem)
			}
		}
		if len(suffixes) == 0 {
			branches = append(branches, prefix)
		} else {
			sub := factorSortedLits(suffixes)
			if hasEmptySuffix {
				branches = append(branches, prefix+"(?:"+sub+")?")
			} else {
				branches = append(branches, prefix+sub)
			}
		}
		i = j
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return "(?:" + strings.Join(branches, "|") + ")"
}

func commonPrefixLen(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	// Never split inside a multi-byte UTF-8 rune: if mismatch occurred at a UTF-8
	// continuation byte (10xxxxxx), step back to the leading rune-start byte!
	if (i < len(a) && (a[i]&0xC0) == 0x80) || (i < len(b) && (b[i]&0xC0) == 0x80) {
		for i > 0 && (a[i]&0xC0) == 0x80 {
			i--
		}
	}
	return i
}
