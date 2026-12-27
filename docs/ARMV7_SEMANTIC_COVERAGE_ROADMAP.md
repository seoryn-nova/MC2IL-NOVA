# ARMv7-A / Thumb-2 Semantic Coverage Roadmap

## Objective

Make MC2IL recover ARMv7-A application code into semantically faithful ISIL, then valid managed CIL that ILSpy can render as C# 7.3 for Unity 2018.4.11f1.

This is not a promise to translate every possible 32-bit ARM encoding into C#. The target is an explicit, tested implementation of the relevant ARMv7-A user-mode application profile and its ABI. Privileged/system instructions, architecturally unpredictable encodings, embedded data, and environment-specific operations must be classified explicitly rather than silently assigned invented C# behavior.

## Target profile

Primary real-world target:
- Free Fire 1.62.2 Android ARMv7.
- Unity 2018.4.11f1.
- IL2CPP metadata 24.1.
- AAPCS32 / ARM EABI.
- ARM state (A32) and Thumb-2 (T32) as indicated by function-pointer bit 0.
- VFP/NEON code encountered in the target binary.

The target profile must be recorded with every coverage result. A statement about this binary does not automatically establish full support for every ARMv7-A optional extension or every ARM ABI.

## Current implementation baseline (source inspection)

- Native decoding is performed through AssetRipper.Gee.External.Capstone 2.3.2.
- `ArmV7Utils.Decode` selects ARM or Thumb mode from the function address, enables instruction details and Skip Data mode, and returns Capstone records.
- `ArmV7InstructionSet.Lifter` is a hand-written semantic translator from decoded records into MC2IL ISIL.
- Implemented lowering paths currently include subsets of:
  - NOP / IT predicate handling.
  - PUSH / POP, VPUSH / VPOP, and selected block transfers.
  - MOV, MOVW, MOVT, MVN, VMOV, ADR.
  - LDR/STR byte, halfword, word, signed loads, VLDR/VSTR.
  - CMP, CMN, TST, TEQ and synthesized condition flags.
  - B, BL, BLX, BX, CBZ, CBNZ and selected return/tail-branch forms.
  - SXTB/SXTH/UXTB/UXTH, MLA/MLS, UMULL, UBFX.
  - selected VFP conversions, comparisons, negation and arithmetic.
  - selected NEON immediate initialization and contiguous VLD1/VST1 D-register transfers.
- The fallback path emits `OpCode.NotImplemented`. That is intentional evidence of missing semantics, not a successful translation.
- Even a recognized mnemonic is not sufficient proof of correctness: operand modifiers, condition codes, flag updates, writeback, register overlap, alignment and exception behavior must also match the architecture.

## Required coverage layers

1. **Decode coverage**
   - Decode ARM and Thumb-2 instruction boundaries correctly.
   - Preserve instruction ID, original bytes, address, operands, condition, writeback, shifts, lane/vector metadata and target state.
   - Distinguish code from literal pools, inline jump tables and embedded data.
2. **ISIL semantic coverage**
   - Define exact behavior for every supported instruction form.
   - Model 32-bit wraparound, signed/unsigned arithmetic, shifter carry, NZCV flags, predication, PC reads/writes, memory widths, sign extension, exclusive access and memory ordering.
   - Never clear or reuse register facts across control-flow edges unless dominance and path conditions prove it safe.
3. **AAPCS32 / runtime ABI**
   - Validate core/VFP argument allocation, split aggregates, hidden return buffers, stack offsets, alignment, variadic calls, method-info arguments and interworking between ARM/Thumb.
4. **CIL emission**
   - Emit type-correct, stack-balanced CIL for each ISIL form.
   - No fake default operands or placeholder null references that turn an unknown native operation into plausible but wrong managed behavior.
   - Track a per-method CIL stack audit and preserve method/PC/opcode provenance.
5. **C# presentation**
   - Decompile only after CIL is valid. C# readability is a presentation layer, not a correctness oracle.

## Instruction-family work queue

| Family | Required semantic cases |
|---|---|
| Data processing | AND/EOR/SUB/RSB/ADD/ADC/SBC/RSC/ORR/BIC/MOV/MVN, immediate and register shifters, aliases, S-bit behavior |
| Multiply / DSP | MUL/MLA/MLS, long multiply and accumulate, signed/unsigned variants, saturation, parallel DSP and polynomial operations |
| Compare / flags | CMP/CMN/TST/TEQ, APSR/NZCV effects, carry and overflow, conditional execution and IT blocks |
| Loads / stores | Addressing modes, pre/post-index, writeback, byte/half/word/doubleword, signed loads, literal loads, unaligned behavior |
| Multiple / stack | LDM/STM variants, PUSH/POP aliases, PC/LR transfers, register-list ordering and base-register overlap |
| Branch / control | B/BL/BLX/BX, CBZ/CBNZ, TBB/TBH, interworking, tail calls, table branches and returns |
| VFP | Scalar S/D registers, precision, rounding, conversions, comparisons, FPSCR effects, stack transfers and multiple transfers |
| NEON | Q/D aliasing, lane operations, structure loads/stores, element widths, arithmetic, shifts, saturation, permutation and narrowing/widening |
| Exclusives / atomics | LDREX/STREX families, acquire/release variants where applicable, barriers and retry-loop semantics |
| Miscellaneous | REV/REV16/REVSH, CLZ, bitfield operations, extend/pack, hints, barriers, system instructions and architecturally reserved cases |

## Correctness gates

An instruction family is complete only when all of the following are present:
- A32 and T32 fixtures for each encoding form relevant to the target profile.
- Expected decode fields and original instruction bytes.
- Expected ISIL sequence and control-flow edges.
- Boundary tests for register aliasing, 32-bit overflow, shifts by 0/32/greater-than-width, carry/overflow, writeback and memory widths.
- A differential execution test against an independent ARM reference (for example Unicorn or QEMU) for deterministic register/memory/flag outcomes.
- CIL stack/type verification and a C# compile/decompile smoke test.
- Real-binary corpus evidence showing the form occurs (or an explicit profile reason why it does not).

Do not mark a family complete merely because Capstone decoded it, because the emitted C# compiles, or because the ISIL contains no `NotImplemented` marker.

## Coverage evidence being added

Every unsupported ARMv7 instruction now records:
- Capstone instruction ID.
- Mnemonic and rendered operands.
- Exact encoding bytes.
- Native address.

The recovery audit aggregates these samples into `UnsupportedInstructionCoverage`, grouped by instruction ID with occurrence counts and representative encodings. This converts the next full 1.62.2 recovery run into a ranked, reproducible work queue rather than a guess based on a few methods.

## Current status

**INCOMPLETE / NOT ARCHITECTURALLY COMPREHENSIVE.**

The current implementation is a partial ARMv7 lifter. A complete profile requires further instruction semantics, systematic fixtures, differential testing and end-to-end validation. No Unity integration or original-game behavioral equivalence is implied by this roadmap.
