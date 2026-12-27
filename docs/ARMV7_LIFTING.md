# ARMv7 lifting in MC2IL-NOVA

## Scope

The initial target is ARMv7-A code used by Android `armeabi-v7a` IL2CPP builds. MC2IL uses Capstone to decode A32 and T32 instructions, then converts decoded instructions into the instruction-set-independent ISIL consumed by the existing analysis and CIL reconstruction pipeline.

This document records the current state of the ARMv7 lifter on `armv7-universal-lifting-20261227`. It does not claim complete ARMv7 ISA coverage.

## Pipeline

1. `ArmV7Utils.Decode` decodes A32 or T32 bytes and requests detailed operands from Capstone.
2. `ArmV7InstructionSet.Lifter` translates each decoded native instruction into ISIL.
3. Existing control-flow, stack, type, and method-analysis passes process the ISIL.
4. The CIL writer emits managed method bodies; the ILanguageDecompiler project can emit C# from recovered assemblies.

A successful Capstone decode is not proof that MC2IL has implemented an instruction's semantics. Decoder coverage and semantic-lifter coverage must be measured separately.

## New explicit lowerings on this branch

| Instruction | Lowering |
| --- | --- |
| `CLZ` | 32-bit parallel-popcount sequence; defines the zero-input result as 32 |
| `REV` | Four byte masks, shifts, and ORs |
| `REV16` | Byte reversal independently within each halfword |
| `REVSH` | Low-halfword byte reversal followed by signed 16-to-32 extension |
| `RBIT` | Staged pair, nibble, byte, and halfword bit reversal |
| `SBFX` | Left shift followed by arithmetic right shift |
| `BFI` | Preserve destination bits outside the field, mask shifted source, and merge |
| `BFC` | Clear only the requested destination field |
| `MLA` | 32-bit multiply followed by accumulator addition |
| `MLS` | 32-bit multiply followed by accumulator subtraction |

These lowerings use existing ISIL operations. They do not add a new pseudo-opcode or alter the CIL writer's opcode contract.

## Known remaining coverage work

This is an incremental method lifter, not an ARM emulator. Instructions whose effects are not implemented must remain explicit `NotImplemented` ISIL instructions; they must not be silently treated as NOPs or approximated with unrelated operations.

Areas requiring additional coverage and independent semantic tests include:

- Carry-dependent arithmetic (`ADC`, `SBC`, and `RSC`) and exact NZCV updates.
- Long multiply, multiply-accumulate variants, and high-half products.
- Saturating and parallel DSP operations.
- Exclusive and acquire/release memory operations.
- Complete VFP scalar/vector arithmetic and conversion variants.
- NEON lane, interleaving, widening/narrowing, and saturating operations.
- Table branches, exception/system instructions, and architecture-profile-specific behavior.
- All T32-specific encodings and IT/predication corner cases.

The required subset must be measured against the target binary and its architecture attributes. ARMv7-A, ARMv7-R, and ARMv7-M are not interchangeable profiles, and optional extensions must be detected rather than assumed.

## Regression tests

`MC2IL.Core.Tests/ArmV7BitManipulationTests.cs` contains byte-level A32 and Thumb-2 fixtures assembled with Clang for `armv7a-linux-gnueabihf`. It executes the integer-only ISIL subset emitted by the new lowerings and checks their results for edge cases in both instruction states.

Run the focused suite with:

```sh
dotnet test MC2IL.Core.Tests/MC2IL.Core.Tests.csproj --configuration Release
```

The solution CI also restores, builds, and runs all tests. A branch is not considered validated until those checks pass.

## Next steps toward broad ISA coverage

1. Build a reproducible instruction census from the target `libil2cpp.so`, using correct A32/T32 mode selection and trusted method boundaries.
2. Group decoded instruction IDs and mnemonics by frequency, then prioritize instructions actually used by the target binary.
3. For each supported instruction, define operand widths, side effects, register aliases, flags, PC behavior, memory ordering, and exceptional cases.
4. Add positive and negative byte-level fixtures plus semantic tests for every implemented instruction family.
5. Differential-test representative instruction sequences against a trusted ARMv7 reference executor. Compare registers, NZCV, memory, and branch destinations.
6. Track decoded, fully lifted, partially lifted, and unsupported instructions separately. Publish coverage by instruction count and execution frequency; never call a binary fully recovered merely because all bytes disassembled.

A complete ARMv7-to-ISIL lifter requires this instruction-by-instruction semantic work. C# output is a later presentation of recovered CIL; original source names, comments, and high-level structure generally cannot be reconstructed exactly from machine code alone.
