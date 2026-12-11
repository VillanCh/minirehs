//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99 -Wall
#include "stream_fast.h"
*/
import "C"

import (
	"math/bits"
	"runtime"
	"sync"
	"unsafe"
)

var c99InitOnce sync.Once

// Compile-time invariants ensuring Go and C99 fixed-array sizes match identically.
var (
	_ [FlagWords - C.RAGEL_FLAG_WORDS]byte
	_ [C.RAGEL_FLAG_WORDS - FlagWords]byte
	_ [PendingFlagWords - C.RAGEL_PENDING_WORDS]byte
	_ [C.RAGEL_PENDING_WORDS - PendingFlagWords]byte
	_ [MaxSlots - C.RAGEL_MAX_SLOTS]byte
	_ [C.RAGEL_MAX_SLOTS - MaxSlots]byte
	_ [MaxRegs - C.RAGEL_MAX_REGS]byte
	_ [C.RAGEL_MAX_REGS - MaxRegs]byte
	_ [MaxParallelDFAs - C.RAGEL_MAX_PRODS]byte
	_ [C.RAGEL_MAX_PRODS - MaxParallelDFAs]byte
	_ [MaxCategories - C.RAGEL_MAX_CATEGORIES]byte
	_ [C.RAGEL_MAX_CATEGORIES - MaxCategories]byte
	_ [int(CtxCodeFenceMask) - C.RAGEL_CTX_CODE_FENCE_MASK]byte
	_ [C.RAGEL_CTX_CODE_FENCE_MASK - int(CtxCodeFenceMask)]byte
	_ [stepHistSlots - C.RAGEL_STEP_HIST_SLOTS]byte
	_ [C.RAGEL_STEP_HIST_SLOTS - stepHistSlots]byte
	_ [DirtyChainWords - C.RAGEL_DIRTY_CHAIN_WORDS]byte
	_ [C.RAGEL_DIRTY_CHAIN_WORDS - DirtyChainWords]byte
	_ [int(gateExit) - C.RAGEL_GATE_EXIT]byte
	_ [C.RAGEL_GATE_EXIT - int(gateExit)]byte
)

type cgoScratch struct {
	st          C.ragel_c_scan_state
	headRoles64 [6]C.int64_t
	tailRoles64 [6]C.int64_t
	trans64     [36]C.int64_t
}

func (p *Program) hasC99Fast() bool {
	return p != nil && p.cProg != nil
}

func isPureBinding(b *patBinding) bool {
	return len(b.actions) == 0
}

func isPureLocalPat(binds []patBinding) bool {
	for i := range binds {
		if !isPureBinding(&binds[i]) {
			return false
		}
	}
	return true
}

func (p *Program) initC99Fast() {
	if p == nil || len(p.machines) == 0 || len(p.prodDFAs) > C.RAGEL_MAX_PRODS {
		return
	}
	cm := &p.machines[MachineMain]
	if cm.onAnyByte != nil {
		return
	}
	if (!cm.ac.use32 && len(cm.ac.trans16) == 0) || (cm.ac.use32 && len(cm.ac.trans32) == 0) {
		return
	}

	c99InitOnce.Do(func() {
		C.ragel_c_init_tables(0)
		C.ragel_c_set_win24_lut(C.double(winEntropyLog2_24), (*C.double)(unsafe.Pointer(&winEntropyCLog2CLUT[0])))
	})

	cp := C.ragel_c_prog_alloc()
	if cp == nil {
		return
	}

	ok := true
	if !cm.ac.use32 {
		if C.ragel_c_prog_set_ac16(
			cp,
			C.uint8_t(cm.ac.alphaShift),
			(*C.uint8_t)(unsafe.Pointer(&cm.ac.alphaMap[0])),
			(*C.uint16_t)(unsafe.Pointer(&cm.ac.trans16[0])),
			C.uint32_t(len(cm.ac.trans16)),
		) != 0 {
			ok = false
		}
	} else {
		if C.ragel_c_prog_set_ac32(
			cp,
			C.uint8_t(cm.ac.alphaShift),
			(*C.uint8_t)(unsafe.Pointer(&cm.ac.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&cm.ac.trans32[0])),
			C.uint32_t(len(cm.ac.trans32)),
		) != 0 {
			ok = false
		}
	}

	// Build flat pure-data AC output tables
	if ok {
		var (
			cOutFlat []C.ragel_c_ac_out
			cBinds   []C.ragel_c_pure_bind
			cGuards  []C.ragel_c_guard
			cFlags   []C.uint16_t
			cSlots   []C.ragel_c_slot_delta
			cMasks   []C.uint64_t
			cRawPool []C.uint8_t
		)
		addMask := func(m [4]uint64) C.uint32_t {
			idx := C.uint32_t(len(cMasks) >> 2)
			cMasks = append(cMasks, C.uint64_t(m[0]), C.uint64_t(m[1]), C.uint64_t(m[2]), C.uint64_t(m[3]))
			return idx
		}
		addRaw := func(rb []byte) C.uint32_t {
			off := C.uint32_t(len(cRawPool))
			for _, x := range rb {
				cRawPool = append(cRawPool, C.uint8_t(x))
			}
			return off
		}

		cOutFlat = make([]C.ragel_c_ac_out, len(cm.ac.outFlat))
		for oi := range cm.ac.outFlat {
			ent := &cm.ac.outFlat[oi]
			var co C.ragel_c_ac_out
			co.lit_len = C.uint16_t(ent.litLen)
			if ent.caseExact {
				co.case_exact = 1
				co.raw_off = addRaw(ent.rawBytes)
			}
			switch {
			case ent.isTrimSuffix:
				co.kind = C.RAGEL_AC_TRIM_SUFFIX
				co.suffix_bit = C.uint8_t(ent.suffixBit)
			case ent.isGlushkov:
				if ent.hasPreClass {
					co.kind = C.RAGEL_AC_GLUSHKOV_PRECLASS
					co.pre_mask_idx = addMask(ent.preClass)
				} else {
					co.kind = C.RAGEL_AC_YIELD
				}
			default:
				binds := cm.localPatBinds[ent.targetIdx]
				if isPureLocalPat(binds) {
					co.kind = C.RAGEL_AC_PURE_LEAF
					co.bind_start = C.uint32_t(len(cBinds))
					for bi := range binds {
						b := &binds[bi]
						var cb C.ragel_c_pure_bind
						cb.guard_start = C.uint32_t(len(cGuards))
						for gi := range b.guards {
							g := &b.guards[gi]
							var cg C.ragel_c_guard
							cg.kind = C.uint8_t(g.kind)
							cg.arg_byte = C.uint8_t(g.argByte)
							cg.arg_reg = C.uint16_t(g.argReg)
							cg.arg_limit = C.int32_t(g.argLimit)
							if g.kind == guardPrevInSet || g.kind == guardNextInSet || g.kind == guardPrevBoundary || g.kind == guardNextBoundary {
								cg.mask_idx = addMask(g.argMask)
							}
							cGuards = append(cGuards, cg)
						}
						cb.guard_end = C.uint32_t(len(cGuards))
						cb.flag_start = C.uint32_t(len(cFlags))
						for _, f := range b.flags {
							cFlags = append(cFlags, C.uint16_t(f))
						}
						cb.flag_end = C.uint32_t(len(cFlags))
						cb.slot_start = C.uint32_t(len(cSlots))
						for _, sd := range b.slots {
							cSlots = append(cSlots, C.ragel_c_slot_delta{
								slot:  C.uint16_t(sd.slot),
								delta: C.int32_t(sd.delta),
							})
						}
						cb.slot_end = C.uint32_t(len(cSlots))
						cb.adv_start = C.uint32_t(b.advanceStart)
						cb.adv_end = C.uint32_t(b.advanceEnd)
						cb.ent_start = C.uint32_t(b.entryStart)
						cb.ent_end = C.uint32_t(b.entryEnd)
						cb.g_flag = C.uint16_t(b.gFlag)
						cb.g_op = C.uint8_t(b.gOp)
						cb.primary_cat = C.uint8_t(b.primaryCat)
						cBinds = append(cBinds, cb)
					}
					co.bind_end = C.uint32_t(len(cBinds))
				} else {
					co.kind = C.RAGEL_AC_YIELD
				}
			}
			cOutFlat[oi] = co
		}

		var (
			outStartPtr *C.uint32_t
			outEndPtr   *C.uint32_t
			outFlatPtr  *C.ragel_c_ac_out
			bindsPtr    *C.ragel_c_pure_bind
			guardsPtr   *C.ragel_c_guard
			flagsPtr    *C.uint16_t
			slotsPtr    *C.ragel_c_slot_delta
			masksPtr    *C.uint64_t
			rawPtr      *C.uint8_t
		)
		numStates := len(cm.ac.outStart)
		if numStates > 0 {
			outStartPtr = (*C.uint32_t)(unsafe.Pointer(&cm.ac.outStart[0]))
			outEndPtr = (*C.uint32_t)(unsafe.Pointer(&cm.ac.outEnd[0]))
		}
		if len(cOutFlat) > 0 {
			outFlatPtr = &cOutFlat[0]
		}
		if len(cBinds) > 0 {
			bindsPtr = &cBinds[0]
		}
		if len(cGuards) > 0 {
			guardsPtr = &cGuards[0]
		}
		if len(cFlags) > 0 {
			flagsPtr = &cFlags[0]
		}
		if len(cSlots) > 0 {
			slotsPtr = &cSlots[0]
		}
		if len(cMasks) > 0 {
			masksPtr = &cMasks[0]
		}
		if len(cRawPool) > 0 {
			rawPtr = &cRawPool[0]
		}

		if C.ragel_c_prog_set_ac_outputs(
			cp,
			outStartPtr, outEndPtr, C.uint32_t(numStates),
			outFlatPtr, C.uint32_t(len(cOutFlat)),
			bindsPtr, C.uint32_t(len(cBinds)),
			guardsPtr, C.uint32_t(len(cGuards)),
			flagsPtr, C.uint32_t(len(cFlags)),
			slotsPtr, C.uint32_t(len(cSlots)),
			masksPtr, C.uint32_t(len(cMasks)),
			rawPtr, C.uint32_t(len(cRawPool)),
		) != 0 {
			ok = false
		}

		if ok && p.numChains > 0 {
			cChains := make([]C.ragel_c_chain_meta, p.numChains)
			for ci := 0; ci < p.numChains; ci++ {
				cChains[ci] = C.ragel_c_chain_meta{
					step_base:   C.uint32_t(p.chainStepBase[ci]),
					opt_mask:    C.uint32_t(p.chainOptMask[ci]),
					total_steps: C.uint8_t(p.totalSteps[ci]),
				}
			}
			cEntries := make([]C.uint16_t, len(p.entryTable))
			for ei := range p.entryTable {
				cEntries[ei] = C.uint16_t(p.entryTable[ei].chainID)
			}
			cAdvs := make([]C.ragel_c_advance_edge, len(p.advanceTable))
			for ai := range p.advanceTable {
				adv := &p.advanceTable[ai]
				cAdvs[ai] = C.ragel_c_advance_edge{
					chain_id: C.uint16_t(adv.chainID),
					step_idx: C.uint8_t(adv.stepIdx),
					max_gap:  C.int32_t(adv.maxGap),
				}
			}
			var entPtr *C.uint16_t
			var advPtr *C.ragel_c_advance_edge
			if len(cEntries) > 0 {
				entPtr = &cEntries[0]
			}
			if len(cAdvs) > 0 {
				advPtr = &cAdvs[0]
			}
			if C.ragel_c_prog_set_chains(
				cp,
				&cChains[0], C.uint32_t(len(cChains)),
				entPtr, C.uint32_t(len(cEntries)),
				advPtr, C.uint32_t(len(cAdvs)),
			) != 0 {
				ok = false
			}
		}
	}

	if ok {
		C.ragel_c_prog_set_starters(
			cp,
			(*C.uint64_t)(unsafe.Pointer(&cm.starterMask[0])),
			(*C.uint64_t)(unsafe.Pointer(&cm.starterAccept1Mask[0])),
			(*C.uint64_t)(unsafe.Pointer(&cm.starterUnionNext[0][0])),
		)
		var stStart, stEnd [256]C.uint32_t
		var stFlat []C.ragel_c_starter
		gMap := make(map[uint16]uint16)
		var gList []uint16
		for b := 0; b < 256; b++ {
			stStart[b] = C.uint32_t(len(stFlat))
			for si := range cm.starters[b] {
				s := &cm.starters[b][si]
				cIdx, exists := gMap[s.gIdx]
				if !exists {
					cIdx = uint16(len(gList))
					gMap[s.gIdx] = cIdx
					gList = append(gList, s.gIdx)
				}
				var cs C.ragel_c_starter
				cs.g_idx = C.uint16_t(cIdx)
				cs.can_accept1 = boolToU8(s.canAccept1)
				cs.has_zw = boolToU8(s.hasZW)
				for w := 0; w < 8; w++ {
					cs.init_bits[w] = C.uint64_t(s.initBits[w])
				}
				for w := 0; w < 4; w++ {
					cs.next_valid[w] = C.uint64_t(s.nextValid[w])
				}
				stFlat = append(stFlat, cs)
			}
			stEnd[b] = C.uint32_t(len(stFlat))
		}
		if len(stFlat) > 0 && len(gList) > 0 {
			if C.ragel_c_prog_set_starter_nfas(
				cp,
				&stStart[0], &stEnd[0],
				&stFlat[0], C.uint32_t(len(stFlat)),
				C.uint32_t(len(gList)),
			) != 0 {
				ok = false
			}
			for ci, origIdx := range gList {
				if !ok {
					break
				}
				gp := &cm.glushkovs[origIdx]
				nw := gp.nword
				var ct8, em8, la8 [8]C.uint64_t
				if gp.single {
					ct8[0] = C.uint64_t(gp.chainTarget1)
					em8[0] = C.uint64_t(gp.excMask1)
					la8[0] = C.uint64_t(gp.lastAny1)
				} else {
					for w := 0; w < nw && w < 8; w++ {
						ct8[w] = C.uint64_t(gp.chainTgt[w])
						em8[w] = C.uint64_t(gp.excMask[w])
						la8[w] = C.uint64_t(gp.lastAny[w])
					}
				}
				reachFlat := make([]C.uint64_t, 256*nw)
				if gp.single {
					for b := 0; b < 256; b++ {
						reachFlat[b] = C.uint64_t(gp.reach1[b])
					}
				} else {
					for k := 0; k < len(gp.reachFlat) && k < len(reachFlat); k++ {
						reachFlat[k] = C.uint64_t(gp.reachFlat[k])
					}
				}
				var excFlat []C.uint64_t
				var excRows int
				if gp.single {
					excRows = len(gp.excFollow1)
					excFlat = make([]C.uint64_t, excRows)
					for r := 0; r < excRows; r++ {
						excFlat[r] = C.uint64_t(gp.excFollow1[r])
					}
				} else {
					excRows = len(gp.excFlw)
					excFlat = make([]C.uint64_t, excRows*nw)
					for r := 0; r < excRows; r++ {
						for w := 0; w < nw; w++ {
							excFlat[r*nw+w] = C.uint64_t(gp.excFlw[r][w])
						}
					}
				}
				var excPtr *C.uint64_t
				if len(excFlat) > 0 {
					excPtr = &excFlat[0]
				}
				if C.ragel_c_prog_set_glushkov(
					cp, C.uint32_t(ci), C.uint8_t(nw), boolToU8(gp.hasZW),
					&ct8[0], &em8[0], &la8[0],
					&reachFlat[0], C.uint32_t(len(reachFlat)),
					excPtr, C.uint32_t(excRows),
				) != 0 {
					ok = false
					break
				}
			}
		}
	}

	tries := [4]*pureTrieDFA{&cm.rawSOITrie, &cm.trimSOITrie, &cm.solStrictTrie, &cm.solIndentTrie}
	for which, tr := range tries {
		if !ok || !tr.enabled || len(tr.trans) == 0 {
			continue
		}
		cTrieOut := make([]C.ragel_c_trie_out, len(tr.outFlat))
		for oi := range tr.outFlat {
			e := &tr.outFlat[oi]
			cTrieOut[oi] = C.ragel_c_trie_out{
				pure_ok:    boolToU8(e.fn == nil),
				exact_trim: boolToU8(e.exactTrim),
				exact_bit:  C.uint8_t(e.exactBit),
				has_flag:   boolToU8(e.hasFlag),
				flag:       C.uint16_t(e.flag),
			}
		}
		var osPtr, oePtr *C.uint32_t
		var ofPtr *C.ragel_c_trie_out
		if len(tr.outStart) > 0 {
			osPtr = (*C.uint32_t)(unsafe.Pointer(&tr.outStart[0]))
			oePtr = (*C.uint32_t)(unsafe.Pointer(&tr.outEnd[0]))
		}
		if len(cTrieOut) > 0 {
			ofPtr = &cTrieOut[0]
		}
		if C.ragel_c_prog_set_trie(
			cp,
			C.int(which),
			C.uint8_t(tr.alphaShift),
			(*C.uint8_t)(unsafe.Pointer(&tr.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&tr.trans[0])),
			C.uint32_t(len(tr.trans)),
			osPtr, oePtr, C.uint32_t(len(tr.outStart)),
			ofPtr, C.uint32_t(len(cTrieOut)),
		) != 0 {
			ok = false
			break
		}
	}

	for pi := range p.prodDFAs {
		if !ok {
			break
		}
		pr := &p.prodDFAs[pi]
		if len(pr.trans) == 0 {
			ok = false
			break
		}
		cEffTab := make([]C.ragel_c_dfa_trans_eff, len(pr.effTable))
		for ei := range pr.effTable {
			ed := &pr.effTable[ei]
			pure := true
			for k := ed.effStart; k < ed.effEnd; k++ {
				op := pr.effects[k].op
				if op > dfaEffSetRegMax {
					pure = false
					break
				}
			}
			cEffTab[ei] = C.ragel_c_dfa_trans_eff{
				next_state: C.uint16_t(ed.nextState),
				pure_ok:    boolToU8(pure),
				eff_start:  C.uint32_t(ed.effStart),
				eff_end:    C.uint32_t(ed.effEnd),
			}
		}
		cEffs := make([]C.ragel_c_dfa_eff, len(pr.effects))
		for k := range pr.effects {
			e := &pr.effects[k]
			cEffs[k] = C.ragel_c_dfa_eff{
				op:  C.uint8_t(e.op),
				id:  C.uint16_t(e.id),
				val: C.int32_t(e.val),
			}
		}
		var etPtr *C.ragel_c_dfa_trans_eff
		var efPtr *C.ragel_c_dfa_eff
		if len(cEffTab) > 0 {
			etPtr = &cEffTab[0]
		}
		if len(cEffs) > 0 {
			efPtr = &cEffs[0]
		}
		if C.ragel_c_prog_add_prod(
			cp,
			C.uint8_t(pr.alphaShift),
			C.uint16_t(pr.deadState),
			(*C.uint8_t)(unsafe.Pointer(&pr.alphaMap[0])),
			(*C.uint32_t)(unsafe.Pointer(&pr.trans[0])),
			C.uint32_t(len(pr.trans)),
			etPtr, C.uint32_t(len(cEffTab)),
			efPtr, C.uint32_t(len(cEffs)),
		) != 0 {
			ok = false
			break
		}
	}

	if !ok {
		C.ragel_c_prog_free(cp)
		return
	}

	p.cProg = unsafe.Pointer(cp)
	runtime.SetFinalizer(p, (*Program).freeC99Fast)
}

func (p *Program) freeC99Fast() {
	if p == nil || p.cProg == nil {
		return
	}
	C.ragel_c_prog_free((*C.ragel_c_prog)(p.cProg))
	p.cProg = nil
	runtime.SetFinalizer(p, nil)
}

func boolToU8(v bool) C.uint8_t {
	if v {
		return 1
	}
	return 0
}

func trackChainPtrs(tr *trackRuntime) (
	stepLastTo, stepUnfTo, stepUnfStart *C.int32_t,
	maxStep, maxUnfStep *C.uint8_t,
	lastHitEnd, lastUnfEnd *C.int32_t,
	chainHits, unfHits, fencedHits *C.uint16_t,
	unfSpanFrom, unfSpanTo *C.int32_t,
) {
	if len(tr.stepLastTo) > 0 {
		stepLastTo = (*C.int32_t)(unsafe.Pointer(&tr.stepLastTo[0]))
		stepUnfTo = (*C.int32_t)(unsafe.Pointer(&tr.stepUnfencedTo[0]))
		stepUnfStart = (*C.int32_t)(unsafe.Pointer(&tr.stepUnfStart[0]))
	}
	if len(tr.chainHits) > 0 {
		maxStep = (*C.uint8_t)(unsafe.Pointer(&tr.maxStepReached[0]))
		maxUnfStep = (*C.uint8_t)(unsafe.Pointer(&tr.maxUnfencedStep[0]))
		lastHitEnd = (*C.int32_t)(unsafe.Pointer(&tr.lastHitEnd[0]))
		lastUnfEnd = (*C.int32_t)(unsafe.Pointer(&tr.lastUnfencedEnd[0]))
		chainHits = (*C.uint16_t)(unsafe.Pointer(&tr.chainHits[0]))
		unfHits = (*C.uint16_t)(unsafe.Pointer(&tr.unfencedHits[0]))
		fencedHits = (*C.uint16_t)(unsafe.Pointer(&tr.fencedHits[0]))
		unfSpanFrom = (*C.int32_t)(unsafe.Pointer(&tr.unfencedSpanFrom[0]))
		unfSpanTo = (*C.int32_t)(unsafe.Pointer(&tr.unfencedSpanTo[0]))
	}
	return
}

func marshalTrackAutomatonIn(st *C.ragel_c_scan_state, tr *trackRuntime) uint64 {
	st.ctx = C.uint16_t(tr.ctx)
	st.total_fence_toggles = C.uint16_t(tr.totalFenceToggles)
	st.has_prev_cat = boolToU8(tr.hasPrevCat)
	st.prev_cat = C.uint8_t(tr.prevCat)
	st.prev_cat_from = C.int32_t(tr.prevCatFrom)
	st.dirty_cat_mask = C.uint16_t(tr.dirtyCatMask)
	st.dirty_bigram_row = C.uint16_t(tr.dirtyBigramRow)

	st.has_pending_trim = boolToU8(tr.hasPendingTrim)
	st.dirty_flag_words = C.uint32_t(tr.dirtyFlagWords)
	st.dirty_slot_mask[0] = C.uint64_t(tr.dirtySlotMask[0])
	st.dirty_slot_mask[1] = C.uint64_t(tr.dirtySlotMask[1])
	st.dirty_reg_mask[0] = C.uint64_t(tr.dirtyRegMask[0])
	st.dirty_reg_mask[1] = C.uint64_t(tr.dirtyRegMask[1])
	for w := 0; w < DirtyChainWords; w++ {
		st.dirty_chain_mask[w] = C.uint64_t(tr.dirtyChainMask[w])
	}

	st.ac_state = C.int32_t(tr.acState)
	st.raw_soi_state = C.uint16_t(tr.rawSOIState)
	st.trim_soi_state = C.uint16_t(tr.trimSOIState)
	st.in_lead_trim = boolToU8(tr.inLeadTrim)
	st.trim_start_idx = C.int32_t(tr.trimStartIdx)
	st.sol_strict_state = C.uint16_t(tr.solStrictState)
	st.sol_strict_start = C.int32_t(tr.solStrictStart)
	st.sol_indent_state = C.uint16_t(tr.solIndentState)
	st.sol_indent_start = C.int32_t(tr.solIndentStart)
	st.in_line_indent = boolToU8(tr.inLineIndent)
	preProdMask := tr.activeProdMask
	st.active_prod_mask = C.uint64_t(preProdMask)
	for pm := preProdMask; pm != 0; {
		pi := bits.TrailingZeros64(pm)
		pm &= pm - 1
		st.prod_states[pi] = C.uint16_t(tr.prodStates[pi])
	}
	return preProdMask
}

func marshalTrackAutomatonOut(st *C.ragel_c_scan_state, tr *trackRuntime, preProdMask uint64) {
	tr.ctx = ContextFlag(st.ctx)
	tr.totalFenceToggles = uint16(st.total_fence_toggles)
	tr.hasPrevCat = st.has_prev_cat != 0
	tr.prevCat = CategoryID(st.prev_cat)
	tr.prevCatFrom = int32(st.prev_cat_from)
	tr.dirtyCatMask = uint16(st.dirty_cat_mask)
	tr.dirtyBigramRow = uint16(st.dirty_bigram_row)

	tr.hasPendingTrim = st.has_pending_trim != 0
	tr.dirtyFlagWords = uint32(st.dirty_flag_words)
	tr.dirtySlotMask[0] = uint64(st.dirty_slot_mask[0])
	tr.dirtySlotMask[1] = uint64(st.dirty_slot_mask[1])
	tr.dirtyRegMask[0] = uint64(st.dirty_reg_mask[0])
	tr.dirtyRegMask[1] = uint64(st.dirty_reg_mask[1])
	for w := 0; w < DirtyChainWords; w++ {
		tr.dirtyChainMask[w] = uint64(st.dirty_chain_mask[w])
	}

	tr.acState = int(st.ac_state)
	tr.rawSOIState = uint16(st.raw_soi_state)
	tr.trimSOIState = uint16(st.trim_soi_state)
	tr.inLeadTrim = st.in_lead_trim != 0
	tr.trimStartIdx = int(st.trim_start_idx)
	tr.solStrictState = uint16(st.sol_strict_state)
	tr.solStrictStart = int(st.sol_strict_start)
	tr.solIndentState = uint16(st.sol_indent_state)
	tr.solIndentStart = int(st.sol_indent_start)
	tr.inLineIndent = st.in_line_indent != 0
	tr.activeProdMask = uint64(st.active_prod_mask)
	for pm := preProdMask; pm != 0; {
		pi := bits.TrailingZeros64(pm)
		pm &= pm - 1
		tr.prodStates[pi] = uint16(st.prod_states[pi])
	}
}

func (p *Program) runC99TrackFast(trackBuf []byte, cur, limit int, sc *Scratch, tr *trackRuntime) int {
	if limit <= cur || len(trackBuf) == 0 {
		return cur
	}
	st := &sc.cgo.st
	st.pos = C.int32_t(cur)
	st.scan_limit = C.int32_t(limit)
	st.n = C.int32_t(len(trackBuf))
	st.dec_limit = 0
	st.next_win_end = -1
	st.track_only = 1
	st.collect_morph = 0
	st.has_role_lut = 0
	st.need_quote_bracket = 0
	st.enable_sketch12 = 0
	st.enable_b64 = 0
	st.enable_inline_decode = 0

	preProdMask := marshalTrackAutomatonIn(st, tr)
	stepLastTo, stepUnfTo, stepUnfStart, maxStep, maxUnfStep, lastHitEnd, lastUnfEnd, chainHits, unfHits, fencedHits, unfSpanFrom, unfSpanTo := trackChainPtrs(tr)

	newCur := int(C.ragel_scan_raw_fast(
		(*C.ragel_c_prog)(p.cProg),
		(*C.uint8_t)(unsafe.Pointer(&trackBuf[0])),
		nil,
		st,
		nil, nil, nil, nil, nil,
		(*C.uint64_t)(unsafe.Pointer(&tr.flags[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.unfFlags[0])),
		(*C.int32_t)(unsafe.Pointer(&tr.slots[0])),
		(*C.int32_t)(unsafe.Pointer(&tr.regs[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingExactFlags[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingExactUnf[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingSuffixFlags[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingSuffixUnf[0])),
		(*C.uint16_t)(unsafe.Pointer(&tr.catHits[0])),
		(*C.uint16_t)(unsafe.Pointer(&tr.bigram[0][0])),
		stepLastTo, stepUnfTo, stepUnfStart,
		maxStep, maxUnfStep,
		lastHitEnd, lastUnfEnd,
		chainHits, unfHits, fencedHits,
		unfSpanFrom, unfSpanTo,
	))
	if newCur == cur {
		return cur
	}
	marshalTrackAutomatonOut(st, tr, preProdMask)
	return newCur
}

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
	tr := &sc.rawTrack
	st := &sc.cgo.st
	st.pos = C.int32_t(i)
	st.scan_limit = C.int32_t(n)
	st.n = C.int32_t(n)
	st.half = C.int32_t(half)
	st.dec_limit = C.int32_t(decLimit)
	st.win_step = C.int32_t(winStep)
	st.next_win_end = C.int32_t(*nextWinEnd)

	st.track_only = 0
	st.collect_morph = boolToU8(collectMorph)
	st.has_role_lut = boolToU8(roleLUT != nil)
	st.need_quote_bracket = boolToU8(needQuoteBracket)
	st.enable_sketch12 = boolToU8(opts.EnableSketch12)
	st.enable_b64 = boolToU8(opts.EnableBase64Peek)
	st.enable_inline_decode = boolToU8(opts.EnableInlineDecode)
	st.sd_seen_space = boolToU8(sc.sd.seenSpace)

	st.first_non_ws = C.int32_t(rawTrimAcc.firstNonWS)
	st.last_non_ws = C.int32_t(rawTrimAcc.lastNonWS)
	st.first_byte = C.uint8_t(rawTrimAcc.firstByte)
	st.last_byte = C.uint8_t(rawTrimAcc.lastByte)
	st.blanks_seen = C.int32_t(rawTrimAcc.blanksSeen)
	st.blanks_committed = C.int32_t(rawTrimAcc.blanksCommitted)
	st.nl_seen = C.int32_t(rawTrimAcc.nlSeen)
	st.nl_committed = C.int32_t(rawTrimAcc.nlCommitted)

	st.prev_role = C.int32_t(*prevRole)
	st.prev_case = C.uint8_t(*prevCase)
	st.utf8_state = C.uint8_t(*utf8State)
	st.cur_quote_byte = C.uint8_t(sc.curQuoteByte)
	st.cur_bracket_depth = C.int32_t(sc.curBracketDepth)
	st.round_depth = C.int32_t(*roundDepth)
	st.sq_depth = C.int32_t(*sqDepth)
	st.curly_depth = C.int32_t(*curlyDepth)
	st.bracket_imb = C.int32_t(*bracketImb)
	st.raw_max_nest = C.int32_t(*rawMaxNest)
	st.repeat_adj = C.int32_t(*repeatAdj)
	st.periodic_adj = C.int32_t(*periodicAdj)
	st.token_switches = C.int32_t(*tokenSwitches)
	st.case_flips = C.int32_t(*caseFlips)
	st.alpha_adj = C.int32_t(*alphaAdj)

	st.has_win_entropy = boolToU8(sc.Stats.HasWinEntropy)
	st.min_win_entropy = C.double(sc.Stats.MinWinEntropy)
	st.max_win_entropy = C.double(sc.Stats.MaxWinEntropy)
	for w := 0; w < 4; w++ {
		st.raw_byte_mask[w] = C.uint64_t(sc.Stats.RawByteMask[w])
	}

	if opts.EnableSketch12 {
		st.sk_cnt = C.int32_t(sc.rawSketch.cnt)
		st.sk_b0 = C.uint8_t(sc.rawSketch.b0)
		st.sk_b1 = C.uint8_t(sc.rawSketch.b1)
		st.sk_g3 = C.uint64_t(sc.rawSketch.g3)
		for k := 0; k < 12; k++ {
			st.sk_acc[k] = C.float(sc.rawSketch.acc[k])
		}
	}

	if opts.EnableBase64Peek {
		st.b64_jwt_pos = C.int32_t(sc.b64State.jwtPos)
		st.b64_jwt_start = C.int32_t(sc.b64State.jwtStart)
		st.b64_jwt_end = C.int32_t(sc.b64State.jwtEnd)
		st.b64_jwt_matched = boolToU8(sc.b64State.jwtMatched)
		st.b64_jwt_active = boolToU8(sc.b64State.jwtActive)
		st.b64_jwt_in_fence = boolToU8(sc.b64State.jwtInFence)
		st.b64_cur_start = C.int32_t(sc.b64State.curStart)
		st.b64_cur_pad = C.int32_t(sc.b64State.curPad)
		st.b64_cur_in_fence = boolToU8(sc.b64State.curInFence)
		st.b64_best_from = C.int32_t(sc.b64State.bestFrom)
		st.b64_best_to = C.int32_t(sc.b64State.bestTo)
		st.b64_best_in_fence = boolToU8(sc.b64State.bestInFence)
	}

	preProdMask := marshalTrackAutomatonIn(st, tr)
	stepLastTo, stepUnfTo, stepUnfStart, maxStep, maxUnfStep, lastHitEnd, lastUnfEnd, chainHits, unfHits, fencedHits, unfSpanFrom, unfSpanTo := trackChainPtrs(tr)

	var rolePtr *C.uint8_t
	if roleLUT != nil {
		rolePtr = (*C.uint8_t)(unsafe.Pointer(&roleLUT[0]))
	}
	var headPtr, tailPtr, transPtr *C.int64_t
	const is64BitInt = unsafe.Sizeof(int(0)) == 8
	if collectMorph && roleLUT != nil {
		if is64BitInt {
			headPtr = (*C.int64_t)(unsafe.Pointer(&sc.Stats.HeadRoles[0]))
			tailPtr = (*C.int64_t)(unsafe.Pointer(&sc.Stats.TailRoles[0]))
			transPtr = (*C.int64_t)(unsafe.Pointer(&sc.Stats.Trans[0]))
		} else {
			for k := 0; k < 6; k++ {
				sc.cgo.headRoles64[k] = C.int64_t(sc.Stats.HeadRoles[k])
				sc.cgo.tailRoles64[k] = C.int64_t(sc.Stats.TailRoles[k])
			}
			for k := 0; k < 36; k++ {
				sc.cgo.trans64[k] = C.int64_t(sc.Stats.Trans[k])
			}
			headPtr = &sc.cgo.headRoles64[0]
			tailPtr = &sc.cgo.tailRoles64[0]
			transPtr = &sc.cgo.trans64[0]
		}
	}

	newI := int(C.ragel_scan_raw_fast(
		(*C.ragel_c_prog)(p.cProg),
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		rolePtr,
		st,
		(*C.uint32_t)(unsafe.Pointer(&sc.rawFreq[0])),
		headPtr,
		tailPtr,
		transPtr,
		(*C.uint8_t)(unsafe.Pointer(&sc.win24Freq[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.flags[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.unfFlags[0])),
		(*C.int32_t)(unsafe.Pointer(&tr.slots[0])),
		(*C.int32_t)(unsafe.Pointer(&tr.regs[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingExactFlags[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingExactUnf[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingSuffixFlags[0])),
		(*C.uint64_t)(unsafe.Pointer(&tr.pendingSuffixUnf[0])),
		(*C.uint16_t)(unsafe.Pointer(&tr.catHits[0])),
		(*C.uint16_t)(unsafe.Pointer(&tr.bigram[0][0])),
		stepLastTo, stepUnfTo, stepUnfStart,
		maxStep, maxUnfStep,
		lastHitEnd, lastUnfEnd,
		chainHits, unfHits, fencedHits,
		unfSpanFrom, unfSpanTo,
	))

	if newI == i {
		return i
	}

	if collectMorph && roleLUT != nil && !is64BitInt {
		for k := 0; k < 6; k++ {
			sc.Stats.HeadRoles[k] = int(sc.cgo.headRoles64[k])
			sc.Stats.TailRoles[k] = int(sc.cgo.tailRoles64[k])
		}
		for k := 0; k < 36; k++ {
			sc.Stats.Trans[k] = int(sc.cgo.trans64[k])
		}
	}

	*nextWinEnd = int(st.next_win_end)
	sc.sd.seenSpace = st.sd_seen_space != 0

	rawTrimAcc.firstNonWS = int(st.first_non_ws)
	rawTrimAcc.lastNonWS = int(st.last_non_ws)
	rawTrimAcc.firstByte = byte(st.first_byte)
	rawTrimAcc.lastByte = byte(st.last_byte)
	rawTrimAcc.blanksSeen = int(st.blanks_seen)
	rawTrimAcc.blanksCommitted = int(st.blanks_committed)
	rawTrimAcc.nlSeen = int(st.nl_seen)
	rawTrimAcc.nlCommitted = int(st.nl_committed)

	*prevRole = int(st.prev_role)
	*prevCase = byte(st.prev_case)
	*utf8State = byte(st.utf8_state)
	sc.curQuoteByte = byte(st.cur_quote_byte)
	sc.curBracketDepth = int(st.cur_bracket_depth)
	*roundDepth = int(st.round_depth)
	*sqDepth = int(st.sq_depth)
	*curlyDepth = int(st.curly_depth)
	*bracketImb = int(st.bracket_imb)
	*rawMaxNest = int(st.raw_max_nest)
	*repeatAdj = int(st.repeat_adj)
	*periodicAdj = int(st.periodic_adj)
	*tokenSwitches = int(st.token_switches)
	*caseFlips = int(st.case_flips)
	*alphaAdj = int(st.alpha_adj)

	sc.Stats.HasWinEntropy = st.has_win_entropy != 0
	sc.Stats.MinWinEntropy = float64(st.min_win_entropy)
	sc.Stats.MaxWinEntropy = float64(st.max_win_entropy)
	for w := 0; w < 4; w++ {
		sc.Stats.RawByteMask[w] = uint64(st.raw_byte_mask[w])
	}

	if opts.EnableSketch12 {
		sc.rawSketch.cnt = int(st.sk_cnt)
		sc.rawSketch.b0 = byte(st.sk_b0)
		sc.rawSketch.b1 = byte(st.sk_b1)
		sc.rawSketch.g3 = uint64(st.sk_g3)
		for k := 0; k < 12; k++ {
			sc.rawSketch.acc[k] = float32(st.sk_acc[k])
		}
	}

	if opts.EnableBase64Peek {
		sc.b64State.jwtPos = int(st.b64_jwt_pos)
		sc.b64State.jwtStart = int(st.b64_jwt_start)
		sc.b64State.jwtEnd = int(st.b64_jwt_end)
		sc.b64State.jwtMatched = st.b64_jwt_matched != 0
		sc.b64State.jwtActive = st.b64_jwt_active != 0
		sc.b64State.jwtInFence = st.b64_jwt_in_fence != 0
		sc.b64State.curStart = int(st.b64_cur_start)
		sc.b64State.curPad = int(st.b64_cur_pad)
		sc.b64State.curInFence = st.b64_cur_in_fence != 0
		sc.b64State.bestFrom = int(st.b64_best_from)
		sc.b64State.bestTo = int(st.b64_best_to)
		sc.b64State.bestInFence = st.b64_best_in_fence != 0
	}

	marshalTrackAutomatonOut(st, tr, preProdMask)

	return newI
}
