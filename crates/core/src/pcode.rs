//! P-code: a register-transfer IR modelled on Ghidra's. Every machine instruction is lifted
//! into a short sequence of these operations, which analysis and the decompiler consume.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Space {
    Const,
    Register,
    Unique,
    Ram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Varnode {
    pub space: Space,
    pub offset: u64,
    pub size: u8,
}

impl Varnode {
    pub fn constant(v: u64, size: u8) -> Self {
        Varnode { space: Space::Const, offset: v & crate::util::mask(size), size }
    }
    pub fn reg(offset: u64, size: u8) -> Self {
        Varnode { space: Space::Register, offset, size }
    }
    pub fn unique(offset: u64, size: u8) -> Self {
        Varnode { space: Space::Unique, offset, size }
    }
    pub fn ram(addr: u64, size: u8) -> Self {
        Varnode { space: Space::Ram, offset: addr, size }
    }
    pub fn is_const(&self) -> bool {
        self.space == Space::Const
    }
    pub fn is_reg(&self) -> bool {
        self.space == Space::Register
    }
}

impl fmt::Display for Varnode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.space {
            Space::Const => write!(f, "0x{:x}:{}", self.offset, self.size),
            Space::Register => write!(f, "{}", crate::arch::x86::regs::reg_name(self.offset, self.size)),
            Space::Unique => write!(f, "u_{:x}:{}", self.offset, self.size),
            Space::Ram => write!(f, "[ram:0x{:x}]:{}", self.offset, self.size),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpCode {
    Copy,
    Load,
    Store,
    Branch,
    CBranch,
    BranchInd,
    Call,
    CallInd,
    CallOther,
    Return,
    IntEqual,
    IntNotEqual,
    IntSLess,
    IntSLessEqual,
    IntLess,
    IntLessEqual,
    IntZExt,
    IntSExt,
    IntAdd,
    IntSub,
    IntCarry,
    IntSCarry,
    IntSBorrow,
    Int2Comp,
    IntNegate,
    IntXor,
    IntAnd,
    IntOr,
    IntLeft,
    IntRight,
    IntSRight,
    IntMult,
    IntDiv,
    IntSDiv,
    IntRem,
    IntSRem,
    BoolNegate,
    BoolXor,
    BoolAnd,
    BoolOr,
    Piece,
    SubPiece,
    PopCount,
    FloatEqual,
    FloatNotEqual,
    FloatLess,
    FloatLessEqual,
    FloatNan,
    FloatAdd,
    FloatSub,
    FloatMult,
    FloatDiv,
    FloatNeg,
    FloatAbs,
    FloatSqrt,
    Int2Float,
    Float2Float,
    Trunc,
}

impl OpCode {
    pub fn name(self) -> &'static str {
        use OpCode::*;
        match self {
            Copy => "COPY",
            Load => "LOAD",
            Store => "STORE",
            Branch => "BRANCH",
            CBranch => "CBRANCH",
            BranchInd => "BRANCHIND",
            Call => "CALL",
            CallInd => "CALLIND",
            CallOther => "CALLOTHER",
            Return => "RETURN",
            IntEqual => "INT_EQUAL",
            IntNotEqual => "INT_NOTEQUAL",
            IntSLess => "INT_SLESS",
            IntSLessEqual => "INT_SLESSEQUAL",
            IntLess => "INT_LESS",
            IntLessEqual => "INT_LESSEQUAL",
            IntZExt => "INT_ZEXT",
            IntSExt => "INT_SEXT",
            IntAdd => "INT_ADD",
            IntSub => "INT_SUB",
            IntCarry => "INT_CARRY",
            IntSCarry => "INT_SCARRY",
            IntSBorrow => "INT_SBORROW",
            Int2Comp => "INT_2COMP",
            IntNegate => "INT_NEGATE",
            IntXor => "INT_XOR",
            IntAnd => "INT_AND",
            IntOr => "INT_OR",
            IntLeft => "INT_LEFT",
            IntRight => "INT_RIGHT",
            IntSRight => "INT_SRIGHT",
            IntMult => "INT_MULT",
            IntDiv => "INT_DIV",
            IntSDiv => "INT_SDIV",
            IntRem => "INT_REM",
            IntSRem => "INT_SREM",
            BoolNegate => "BOOL_NEGATE",
            BoolXor => "BOOL_XOR",
            BoolAnd => "BOOL_AND",
            BoolOr => "BOOL_OR",
            Piece => "PIECE",
            SubPiece => "SUBPIECE",
            PopCount => "POPCOUNT",
            FloatEqual => "FLOAT_EQUAL",
            FloatNotEqual => "FLOAT_NOTEQUAL",
            FloatLess => "FLOAT_LESS",
            FloatLessEqual => "FLOAT_LESSEQUAL",
            FloatNan => "FLOAT_NAN",
            FloatAdd => "FLOAT_ADD",
            FloatSub => "FLOAT_SUB",
            FloatMult => "FLOAT_MULT",
            FloatDiv => "FLOAT_DIV",
            FloatNeg => "FLOAT_NEG",
            FloatAbs => "FLOAT_ABS",
            FloatSqrt => "FLOAT_SQRT",
            Int2Float => "INT2FLOAT",
            Float2Float => "FLOAT2FLOAT",
            Trunc => "TRUNC",
        }
    }

    pub fn is_branch(self) -> bool {
        matches!(self, OpCode::Branch | OpCode::CBranch | OpCode::BranchInd | OpCode::Return)
    }
}

#[derive(Clone, Debug)]
pub struct PcodeOp {
    /// Address of the machine instruction this op came from.
    pub addr: u64,
    pub opcode: OpCode,
    pub output: Option<Varnode>,
    pub inputs: Vec<Varnode>,
    /// Name of the user-defined operation for CALLOTHER (e.g. "syscall", "cpuid").
    pub callother: Option<&'static str>,
}

impl fmt::Display for PcodeOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(o) = &self.output {
            write!(f, "{} = ", o)?;
        }
        write!(f, "{}", self.opcode.name())?;
        if let Some(n) = self.callother {
            write!(f, " \"{}\"", n)?;
        }
        for (i, v) in self.inputs.iter().enumerate() {
            write!(f, "{}{}", if i == 0 { " " } else { ", " }, v)?;
        }
        Ok(())
    }
}
