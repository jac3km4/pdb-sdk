//! CodeView type records for TPI and ID records for IPI.
//!
//! Leaf records have an outer length prefix; embedded field-list members do
//! not. The enums encode the kind and body, not the outer length or padding.
//! PDB leaf records are four-byte aligned, unlike object-file `.debug$T` records.
//! See LLVM's [type record reference](https://llvm.org/docs/PDB/CodeViewTypes.html)
//! and [TPI/IPI documentation](https://llvm.org/docs/PDB/TpiStream.html).

use std::fmt::Debug;

use declio::ctx::Len;
use declio::util::LittleEndian;
use declio::{Decode, Encode, EncodedSize};
use modular_bitfield::prelude::*;

use crate::utils::StrBuf;
use crate::{
    Guid, Integer, TypeIndex, codecs, constants, impl_bitfield_codecs,
    impl_bitfield_specifier_codecs,
};

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS", id_type = "LittleEndian<u16>")]
/// Supported TPI leaf records and embedded field-list member records.
///
/// Member variants belong inside `FieldList`; this enum does not enforce that
/// distinction when constructing or encoding records.
pub enum TypeRecord {
    #[declio(id = "constants::LF_POINTER.into()")]
    /// Describes a pointer to another type.
    Pointer {
        /// The type being pointed to.
        #[declio(with = "codecs::optional_non_zero")]
        referent: Option<TypeIndex>,
        /// Pointer attributes.
        properties: PointerProperties,
        /// The class containing the member pointer.
        #[declio(skip_if = "!properties.mode().is_member_pointer()")]
        containing_class: Option<TypeIndex>,
        /// ABI representation, required for data-member and member-function pointers.
        #[declio(skip_if = "!properties.mode().is_member_pointer()")]
        representation: Option<PointerToMemberRepresentation>,
    },
    #[declio(id = "constants::LF_MODIFIER.into()")]
    /// Describes a modified type (e.g., const, volatile).
    Modifier {
        /// The type being modified.
        #[declio(with = "codecs::optional_non_zero")]
        modified_type: Option<TypeIndex>,
        /// Modifier attributes.
        properties: ModifierProperties,
    },
    #[declio(id = "constants::LF_PROCEDURE.into()")]
    /// Describes a procedure (function) type.
    Procedure {
        /// Return type of the procedure.
        #[declio(with = "codecs::optional_non_zero")]
        return_type: Option<TypeIndex>,
        /// Calling convention.
        calling_conv: CallingConvention,
        /// Function attributes.
        properties: FunctionProperties,
        /// Number of arguments.
        arg_count: u16,
        /// Type index of the argument list.
        arg_list: TypeIndex,
    },
    #[declio(id = "constants::LF_MFUNCTION.into()")]
    /// Describes a member function type.
    MemberFunction {
        /// Return type of the procedure.
        #[declio(with = "codecs::optional_non_zero")]
        return_type: Option<TypeIndex>,
        /// The class type this method belongs to.
        #[declio(with = "codecs::optional_non_zero")]
        class_type: Option<TypeIndex>,
        /// Type of the `this` pointer.
        #[declio(with = "codecs::optional_non_zero")]
        this_type: Option<TypeIndex>,
        /// Calling convention.
        calling_conv: CallingConvention,
        /// Function attributes.
        properties: FunctionProperties,
        /// Number of arguments.
        arg_count: u16,
        /// Type index of the argument list.
        arg_list: TypeIndex,
        /// Adjustment to the `this` pointer.
        this_adjustment: i32,
    },
    #[declio(id = "constants::LF_LABEL.into()")]
    /// Describes a label type.
    Label(LabelType),
    #[declio(id = "constants::LF_ARGLIST.into()")]
    /// A list of arguments for a procedure.
    ArgList {
        /// Number of elements.
        count: u32,
        /// List of argument type indices.
        #[declio(
            with = "codecs::fixed_list",
            ctx = "(Len(*count as usize), constants::ENDIANESS)"
        )]
        arg_list: Vec<u32>,
    },
    #[declio(id = "constants::LF_FIELDLIST.into()")]
    /// Embedded member records for an aggregate or enumeration.
    FieldList {
        /// List of member fields.
        #[declio(with = "codecs::padded_rem_list")]
        fields: Vec<TypeRecord>,
    },
    #[declio(id = "constants::LF_ARRAY.into()")]
    /// Describes an array type.
    Array {
        /// Type of array elements.
        element_type: TypeIndex,
        /// Type of the array index.
        index_type: TypeIndex,
        /// Total size of the array in bytes (encoded as a numeric leaf).
        size: Integer,
        /// Optional name.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_CLASS.into()")]
    /// Describes a class.
    Class(StructRecord),
    #[declio(id = "constants::LF_STRUCTURE.into()")]
    /// Describes a structure.
    Struct(StructRecord),
    #[declio(id = "constants::LF_INTERFACE.into()")]
    /// Describes an interface.
    Interface(StructRecord),
    /// v2 class record.
    #[declio(id = "constants::LF_CLASS2.into()")]
    Class2(StructRecord2),
    /// v2 structure record.
    #[declio(id = "constants::LF_STRUCTURE2.into()")]
    Struct2(StructRecord2),
    /// v2 interface record.
    #[declio(id = "constants::LF_INTERFACE2.into()")]
    Interface2(StructRecord2),
    #[declio(id = "constants::LF_UNION.into()")]
    /// Describes a union.
    Union(UnionRecord),
    #[declio(id = "constants::LF_ENUM.into()")]
    /// Describes an enumeration.
    Enum(EnumRecord),
    #[declio(id = "constants::LF_TYPESERVER2.into()")]
    /// Contains information about a type server.
    TypeServer2 {
        /// GUID of the type server.
        guid: Guid,
        /// Age of the type server.
        age: u32,
        /// Type-server PDB name.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_VFTABLE.into()")]
    /// Describes a virtual function table.
    VFTable {
        /// Complete class type.
        complete_class: TypeIndex,
        /// Overridden virtual function table.
        #[declio(with = "codecs::optional_non_zero")]
        overriden_vftable: Option<TypeIndex>,
        /// Offset of the virtual function pointer.
        vfptr_offset: u32,
        /// Vtable name followed by method names, prefixed by their total byte length.
        #[declio(with = "vftable_names")]
        names: Vec<StrBuf>,
    },
    #[declio(id = "constants::LF_VTSHAPE.into()")]
    /// Describes the shape of a virtual function table.
    VfTableShape(VftShape),
    #[declio(id = "constants::LF_BITFIELD.into()")]
    /// Describes a bitfield member of a struct/class.
    BitField {
        /// Type of the bitfield.
        field_type: TypeIndex,
        /// Size of the bitfield in bits.
        bit_size: u8,
        /// Offset of the bitfield in bits.
        bit_offset: u8,
    },
    #[declio(id = "constants::LF_BCLASS.into()")]
    /// Base class of a class or struct.
    BaseClass(BaseClasRecord),
    #[declio(id = "constants::LF_BINTERFACE.into()")]
    /// Base interface of a class or struct.
    BaseInterface(BaseClasRecord),
    #[declio(id = "constants::LF_VBCLASS.into()")]
    /// Virtual base class of a class or struct.
    VirtualBaseClass(VirtualBaseClasRecord),
    #[declio(id = "constants::LF_IVBCLASS.into()")]
    /// Indirect virtual base class.
    IndirectVirtualBaseClass(VirtualBaseClasRecord),
    #[declio(id = "constants::LF_VFUNCTAB.into()")]
    /// Pointer to a virtual function table.
    VFPtr {
        /// Reserved padding.
        reserved: [u8; 2],
        /// Type of the virtual function table.
        table_type: TypeIndex,
    },
    #[declio(id = "constants::LF_STMEMBER.into()")]
    /// A static data member of a class.
    StaticDataMember {
        /// Member attributes.
        properties: MemberProperties,
        /// Type of the static data member.
        field_type: TypeIndex,
        /// Name of the static member.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_METHOD.into()")]
    /// An overloaded method.
    OverloadedMethod {
        /// Number of elements.
        count: u16,
        /// Type index of the method list.
        method_list: TypeIndex,
        /// Name of the overloaded method.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_MEMBER.into()")]
    /// A standard data member of a class, struct, or union.
    DataMember {
        /// Member attributes.
        properties: MemberProperties,
        /// Type of the data member.
        #[declio(with = "codecs::optional_non_zero")]
        field_type: Option<TypeIndex>,
        /// Byte offset within the containing object.
        offset: Integer,
        /// Name of the data member.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_NESTTYPE.into()")]
    /// A nested type definition.
    NestedType {
        /// Member attributes.
        properties: MemberProperties,
        /// Type of the nested class/struct/enum.
        nested_type: TypeIndex,
        /// Name of the nested type.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_ONEMETHOD.into()")]
    /// A single method of a class.
    OneMethod {
        /// Member attributes.
        properties: MemberProperties,
        /// Type of the method.
        #[declio(with = "codecs::optional_non_zero")]
        method_type: Option<TypeIndex>,
        /// Offset in the vtable.
        #[declio(skip_if = "!properties.method_kind().is_introducing()")]
        vtable_offset: Option<u32>,
        /// Name of the method.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_ENUMERATE.into()")]
    /// An enumerator value.
    Enumerator {
        /// Member attributes.
        properties: MemberProperties,
        /// Value of the enumerator.
        value: Integer,
        /// Name of the enumerator.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_INDEX.into()")]
    /// A continuation of a field list.
    ListContinuation(#[declio(with = "codecs::list_continuation")] TypeIndex),
    #[declio(id = "constants::LF_METHODLIST.into()")]
    /// A list of methods.
    MethodList {
        /// List of methods.
        #[declio(with = "codecs::padded_rem_list")]
        methods: Vec<MethodListEntry>,
    },
}

// LF_VFTABLE's prefix counts bytes, including each string's NUL terminator,
// not strings. Limit reads without allocating from an untrusted wire length.
mod vftable_names {
    use std::io::Read;

    use super::*;

    pub fn decode<Ctx: Copy, R: Read>(
        ctx: Ctx,
        reader: &mut R,
    ) -> Result<Vec<StrBuf>, declio::Error> {
        let len = u32::decode(constants::ENDIANESS, reader)?;
        let mut payload = reader.take(u64::from(len));
        let mut names = Vec::new();
        while payload.limit() != 0 {
            names.push(StrBuf::decode(ctx, &mut payload)?);
        }
        Ok(names)
    }

    pub fn encode<Ctx: Copy, W: std::io::Write>(
        names: &[StrBuf],
        ctx: Ctx,
        writer: &mut W,
    ) -> Result<(), declio::Error> {
        let mut len = 0u32;
        for name in names {
            if name.as_ref().contains('\0') {
                return Err(declio::Error::new("VFTABLE name contains NUL"));
            }
            let size = u32::try_from(name.encoded_size(ctx))
                .map_err(|_| declio::Error::new("VFTABLE names exceed u32 length"))?;
            len = len
                .checked_add(size)
                .ok_or_else(|| declio::Error::new("VFTABLE names exceed u32 length"))?;
        }
        len.encode(constants::ENDIANESS, writer)?;
        codecs::rem_list::encode(names, ctx, writer)
    }

    pub fn encoded_size<Ctx: Copy>(names: &[StrBuf], ctx: Ctx) -> usize {
        4 + names
            .iter()
            .map(|name| name.encoded_size(ctx))
            .sum::<usize>()
    }
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS", id_type = "LittleEndian<u16>")]
/// Supported IPI records: function identities, strings, and build/source metadata.
///
/// IPI indices are distinct from TPI indices even where fields in this API use
/// the same `TypeIndex` wrapper.
pub enum IdRecord {
    #[declio(id = "constants::LF_FUNC_ID.into()")]
    /// Identifies a function.
    FuncId {
        /// Parent scope type.
        #[declio(with = "codecs::optional_non_zero")]
        parent_scope: Option<TypeIndex>,
        /// Function type.
        function_type: TypeIndex,
        /// Name of the function.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_MFUNC_ID.into()")]
    /// Identifies a member function.
    MemberFuncId {
        /// Type of the class.
        class_type: TypeIndex,
        /// Function type.
        function_type: TypeIndex,
        /// Name of the member function.
        name: StrBuf,
    },
    #[declio(id = "constants::LF_BUILDINFO.into()")]
    /// Contains build information.
    BuildInfo {
        /// Number of arguments.
        count: u16,
        /// Build info arguments.
        #[declio(
            with = "codecs::fixed_list",
            ctx = "(Len(*count as usize), constants::ENDIANESS)"
        )]
        arguments: Vec<u32>,
    },
    #[declio(id = "constants::LF_SUBSTR_LIST.into()")]
    /// References to string records (`LF_SUBSTR_LIST`), not inline strings.
    StringList {
        /// Number of strings.
        count: u32,
        /// IPI string-record indices, represented here as `TypeIndex`.
        #[declio(
            with = "codecs::fixed_list",
            ctx = "(Len(*count as usize), constants::ENDIANESS)"
        )]
        strings: Vec<TypeIndex>,
    },
    #[declio(id = "constants::LF_STRING_ID.into()")]
    /// An ID for a string.
    StringId {
        /// Optional IPI substring-list reference, represented as `TypeIndex`.
        #[declio(with = "codecs::optional_non_zero")]
        id: Option<TypeIndex>,
        /// The string data.
        string: StrBuf,
    },
    #[declio(id = "constants::LF_UDT_SRC_LINE.into()")]
    /// Source line information for a user-defined type.
    UdtSourceLine {
        /// User-defined type.
        udt: TypeIndex,
        /// Source file containing the UDT.
        source_file: TypeIndex,
        /// Line number in the source file.
        line_number: u32,
    },
    #[declio(id = "constants::LF_UDT_MOD_SRC_LINE.into()")]
    /// Module source line information for a user-defined type.
    UdtModSourceLine {
        /// User-defined type.
        udt: TypeIndex,
        /// Source file containing the UDT.
        source_file: TypeIndex,
        /// Line number in the source file.
        line_number: u32,
        /// Module containing the source line.
        module: u16,
    },
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Body shared by `LF_STRUCTURE`, `LF_CLASS`, and `LF_INTERFACE`.
pub struct StructRecord {
    /// Number of members.
    pub member_count: u16,
    /// Class properties.
    pub properties: ClassProperties,
    /// Field list type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub field_list: Option<TypeIndex>,
    /// Derivation list type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub derivation_list: Option<TypeIndex>,
    /// VTable shape type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub vtable_shape: Option<TypeIndex>,
    /// Size in bytes.
    pub size: Integer,
    /// Name of the struct.
    pub name: StrBuf,
    /// Unique name, encoded only when `properties.has_unique_name()` is set.
    #[declio(skip_if = "!properties.has_unique_name()")]
    pub unique_name: StrBuf,
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Body shared by the `LF_STRUCTURE2`, `LF_CLASS2`, and `LF_INTERFACE2` variants.
pub struct StructRecord2 {
    /// Class properties (v2).
    pub properties: ClassPropertiesV2,
    /// Field list type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub field_list: Option<TypeIndex>,
    /// Derivation list type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub derivation_list: Option<TypeIndex>,
    /// VTable shape type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub vtable_shape: Option<TypeIndex>,
    /// Number of members, encoded as a numeric leaf.
    pub member_count: Integer,
    /// Size in bytes.
    pub size: Integer,
    /// Name of the struct.
    pub name: StrBuf,
    /// Unique name, encoded only when `properties.has_unique_name()` is set.
    #[declio(skip_if = "!properties.has_unique_name()")]
    pub unique_name: StrBuf,
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Record describing a union.
pub struct UnionRecord {
    /// Number of members.
    pub member_count: u16,
    /// Class properties.
    pub properties: ClassProperties,
    /// Field list type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub field_list: Option<TypeIndex>,
    /// Size in bytes.
    pub size: Integer,
    /// Name of the union.
    pub name: StrBuf,
    /// Unique name, encoded only when `properties.has_unique_name()` is set.
    #[declio(skip_if = "!properties.has_unique_name()")]
    pub unique_name: StrBuf,
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Record describing an enumeration.
pub struct EnumRecord {
    /// Number of members.
    pub member_count: u16,
    /// Class properties.
    pub properties: ClassProperties,
    /// Underlying integer type.
    #[declio(with = "codecs::optional_non_zero")]
    pub underlying_type: Option<TypeIndex>,
    /// Field list type index.
    #[declio(with = "codecs::optional_non_zero")]
    pub field_list: Option<TypeIndex>,
    /// Name of the enum.
    pub name: StrBuf,
    /// Unique name, encoded only when `properties.has_unique_name()` is set.
    #[declio(skip_if = "!properties.has_unique_name()")]
    pub unique_name: StrBuf,
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Record describing a base class.
pub struct BaseClasRecord {
    /// Member properties.
    pub properties: MemberProperties,
    /// Base class type index.
    pub base_type: TypeIndex,
    /// Offset in the parent class.
    pub offset: Integer,
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Record describing a virtual base class.
pub struct VirtualBaseClasRecord {
    /// Member properties.
    pub properties: MemberProperties,
    /// Base class type index.
    pub base_type: TypeIndex,
    /// Type index of the virtual base pointer.
    pub vbptr_type: TypeIndex,
    /// Offset of the virtual base pointer.
    pub vbptr_offset: Integer,
    /// Index in the virtual base table.
    pub vtable_index: Integer,
}

#[derive(Debug, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// Entry in a method list.
pub struct MethodListEntry {
    /// Member properties.
    pub properties: MemberProperties,
    /// Reserved padding.
    pub reserved: [u8; 2],
    /// Type index of the method.
    #[declio(with = "codecs::optional_non_zero")]
    pub method_type: Option<TypeIndex>,
    /// Vtable offset, encoded only for introducing virtual methods.
    #[declio(skip_if = "!properties.method_kind().is_introducing()")]
    pub vtable_offset: Option<u32>,
}

#[cfg(test)]
mod wire_layout_tests {
    use std::io::Cursor;

    use super::*;

    fn assert_wire(record: &TypeRecord, expected: &[u8]) {
        let mut encoded = Vec::new();
        record.encode((), &mut encoded).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(record.encoded_size(()), expected.len());
    }

    #[test]
    fn v2_member_count_is_a_numeric_leaf() {
        for kind in [0x1608u16, 0x1609, 0x160a] {
            for (count_bytes, expected_count) in [
                (&[0xff, 0x7f][..], 0x7fff),
                (&[0x02, 0x80, 0x00, 0x80][..], 0x8000),
                (&[0x04, 0x80, 0x00, 0x00, 0x01, 0x00][..], 0x10000),
            ] {
                let mut bytes = kind.to_le_bytes().to_vec();
                bytes.extend_from_slice(&[
                    0x00, 0x02, 0x00, 0x00, // properties: unique name
                    0x01, 0x10, 0x00, 0x00, // field list
                    0x02, 0x10, 0x00, 0x00, // derivation list
                    0x03, 0x10, 0x00, 0x00, // vtable shape
                ]);
                bytes.extend_from_slice(count_bytes);
                bytes.extend_from_slice(b"\x08\x00C\0.?AVC@@\0");
                let mut reader = Cursor::new(&bytes);
                let record = TypeRecord::decode((), &mut reader).unwrap();
                assert_eq!(reader.position(), bytes.len() as u64);
                let (TypeRecord::Class2(body)
                | TypeRecord::Struct2(body)
                | TypeRecord::Interface2(body)) = &record
                else {
                    panic!("expected a V2 class record");
                };
                assert!(
                    matches!(body.member_count, Integer::U16(n) if u32::from(n) == expected_count)
                        || matches!(body.member_count, Integer::U32(n) if n == expected_count)
                );
                assert_eq!(u32::from(body.field_list.unwrap()), 0x1001);
                assert_eq!(u32::from(body.derivation_list.unwrap()), 0x1002);
                assert_eq!(u32::from(body.vtable_shape.unwrap()), 0x1003);
                assert!(matches!(body.size, Integer::U16(8)));
                assert_eq!(body.name.as_ref(), "C");
                assert_eq!(body.unique_name.as_ref(), ".?AVC@@");
                assert_wire(&record, &bytes);
                for end in 0..bytes.len() {
                    assert!(TypeRecord::decode((), &mut &bytes[..end]).is_err());
                }
            }
        }
    }

    #[test]
    fn counted_lists_reject_truncated_huge_counts() {
        let mut arglist = constants::LF_ARGLIST.to_le_bytes().to_vec();
        arglist.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(TypeRecord::decode((), &mut arglist.as_slice()).is_err());

        for kind in [constants::LF_BUILDINFO, constants::LF_SUBSTR_LIST] {
            let mut input = kind.to_le_bytes().to_vec();
            if kind == constants::LF_BUILDINFO {
                input.extend_from_slice(&u16::MAX.to_le_bytes());
            } else {
                input.extend_from_slice(&u32::MAX.to_le_bytes());
            }
            assert!(
                IdRecord::decode((), &mut input.as_slice()).is_err(),
                "kind={kind:#x}"
            );
        }
    }

    #[test]
    fn vftable_names_have_a_byte_length_and_stay_bounded() {
        let bytes = b"\x1d\x15\x01\x10\0\0\x02\x10\0\0\x08\0\0\0\x0b\0\0\0vt\0foo\0bar\0";
        let mut input = bytes.to_vec();
        input.extend_from_slice(&[0xf2, 0xf1, 0xaa]);
        let mut reader = Cursor::new(input);
        let record = TypeRecord::decode((), &mut reader).unwrap();
        assert_eq!(reader.position(), bytes.len() as u64);
        let TypeRecord::VFTable {
            complete_class,
            overriden_vftable,
            vfptr_offset,
            names,
        } = &record
        else {
            panic!("expected VFTABLE");
        };
        assert_eq!(u32::from(*complete_class), 0x1001);
        assert_eq!(u32::from(overriden_vftable.unwrap()), 0x1002);
        assert_eq!(*vfptr_offset, 8);
        assert_eq!(
            names.iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
            ["vt", "foo", "bar"]
        );
        assert_wire(&record, bytes);
        for end in 0..bytes.len() {
            assert!(TypeRecord::decode((), &mut &bytes[..end]).is_err());
        }
        // A terminator outside the declared payload must not complete a name.
        let mut unterminated = bytes.to_vec();
        unterminated[14] = 10;
        let mut reader = Cursor::new(unterminated);
        assert!(TypeRecord::decode((), &mut reader).is_err());
        assert_eq!(reader.position(), (bytes.len() - 1) as u64);
        let mut excessive = bytes.to_vec();
        excessive[14..18].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(TypeRecord::decode((), &mut excessive.as_slice()).is_err());
    }

    #[test]
    fn vftable_empty_names_and_embedded_nuls() {
        for names in [vec![], vec![StrBuf::from("")]] {
            let record = TypeRecord::VFTable {
                complete_class: TypeIndex::try_from(0x1001).unwrap(),
                overriden_vftable: None,
                vfptr_offset: 0,
                names,
            };
            let mut bytes = vec![0x1d, 0x15, 1, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let TypeRecord::VFTable { names, .. } = &record else {
                unreachable!()
            };
            bytes.extend_from_slice(&(names.len() as u32).to_le_bytes());
            bytes.extend(std::iter::repeat_n(0, names.len()));
            assert_wire(&record, &bytes);
            let mut reader = Cursor::new(&bytes);
            let TypeRecord::VFTable { names: decoded, .. } =
                TypeRecord::decode((), &mut reader).unwrap()
            else {
                unreachable!()
            };
            assert_eq!(decoded.len(), names.len());
            assert_eq!(reader.position(), bytes.len() as u64);
        }
        assert!(vftable_names::encode(&[StrBuf::from("bad\0name")], (), &mut Vec::new()).is_err());
    }
}

#[cfg(test)]
mod vft_shape_tests {
    use super::*;

    #[test]
    fn bytes_and_roundtrips() {
        use VFTableSlotKind::{Far, Far16, Meta, Near, This};
        for (slots, expected) in [
            (vec![], vec![0, 0]),
            (vec![This], vec![1, 0, 0x20]),
            (vec![This, Near], vec![2, 0, 0x25]),
            (vec![This, Near, Far16], vec![3, 0, 0x25, 0x10]),
            (vec![This, Near, Far, Meta], vec![4, 0, 0x25, 0x64]),
        ] {
            let shape = VftShape { slots };
            let mut bytes = vec![];
            shape.encode((), &mut bytes).unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(shape.encoded_size(()), bytes.len());
            let mut input = bytes.as_slice();
            let decoded = VftShape::decode((), &mut input).unwrap();
            assert!(input.is_empty());
            assert_eq!(decoded.slots, shape.slots);
        }
    }

    #[test]
    fn odd_unused_nibble_is_ignored() {
        let decoded = VftShape::decode((), &mut &[1, 0, 0x2f][..]).unwrap();
        assert_eq!(decoded.slots, [VFTableSlotKind::This]);
    }

    #[test]
    fn rejects_truncation_and_invalid_slots() {
        for bytes in [
            &[][..],
            &[1][..],
            &[1, 0][..],
            &[2, 0][..],
            &[3, 0, 0x25][..],
            &[1, 0, 0xf0][..],
            &[2, 0, 0x2f][..],
        ] {
            assert!(VftShape::decode((), &mut &bytes[..]).is_err());
        }
    }

    #[test]
    fn validates_u16_slot_count() {
        let mut shape = VftShape {
            slots: vec![VFTableSlotKind::Near; usize::from(u16::MAX)],
        };
        let mut bytes = vec![];
        shape.encode((), &mut bytes).unwrap();
        assert_eq!(&bytes[..2], &[0xff, 0xff]);
        let decoded = VftShape::decode((), &mut bytes.as_slice()).unwrap();
        assert_eq!(decoded.slots.len(), usize::from(u16::MAX));
        assert!(
            decoded
                .slots
                .iter()
                .all(|s| *s == VFTableSlotKind::Near)
        );
        shape.slots.push(VFTableSlotKind::Near);
        let mut output = vec![];
        assert!(shape.encode((), &mut output).is_err());
        assert!(output.is_empty());
    }
}

#[derive(Debug, PartialEq, Eq)]
/// `LF_VTSHAPE` body: a `u16` slot count and two four-bit slot kinds per byte.
///
/// The first slot occupies the high nibble; an unused final low nibble is ignored.
pub struct VftShape {
    /// Kinds of vtable slots.
    pub slots: Vec<VFTableSlotKind>,
}

impl<Ctx: Copy> Decode<Ctx> for VftShape {
    fn decode<R>(ctx: Ctx, reader: &mut R) -> Result<Self, declio::Error>
    where
        R: std::io::Read,
    {
        let count = u16::decode(constants::ENDIANESS, reader)?;
        let mut slots = Vec::new();
        for i in (0..usize::from(count)).step_by(2) {
            let byte = u8::decode(ctx, reader)?;
            let high = byte >> 4;
            slots.push(VFTableSlotKind::from_bytes(high).map_err(declio::Error::new)?);
            if i + 1 < usize::from(count) {
                let low = byte & 0x0F;
                slots.push(VFTableSlotKind::from_bytes(low).map_err(declio::Error::new)?);
            }
        }
        Ok(Self { slots })
    }
}

impl<Ctx> Encode<Ctx> for VftShape {
    fn encode<W>(&self, _ctx: Ctx, writer: &mut W) -> Result<(), declio::Error>
    where
        W: std::io::Write,
    {
        let count = u16::try_from(self.slots.len())
            .map_err(|_| declio::Error::new("VftShape slot count exceeds u16 limit"))?;
        count.encode(constants::ENDIANESS, writer)?;
        // LLVM TypeRecordMapping packs the first slot in the high nibble.
        for pair in self.slots.chunks(2) {
            let mut byte = (pair[0] as u8) << 4;
            if let Some(slot) = pair.get(1) {
                byte |= *slot as u8;
            }
            writer.write_all(&[byte])?;
        }
        Ok(())
    }
}

impl<Ctx> EncodedSize<Ctx> for VftShape {
    fn encoded_size(&self, _ctx: Ctx) -> usize {
        u16::default_encoded_size(()) + self.slots.len().div_ceil(2)
    }
}

#[bitfield(bits = 32)]
#[derive(Debug, Clone, Copy)]
/// Attributes of a pointer (kind, mode, modifiers, etc).
pub struct PointerProperties {
    /// Kind of pointer.
    pub kind: PointerKind,
    /// Mode of the pointer.
    pub mode: PointerMode,
    /// Is flat 32-bit pointer.
    pub is_flat32: bool,
    /// Is volatile.
    pub is_volatile: bool,
    /// Is const.
    pub is_const: bool,
    /// Is unaligned.
    pub is_unaligned: bool,
    /// Is restricted.
    pub is_restrict: bool,
    /// Size of the pointer in bytes.
    pub size: B6,
    /// Marks a WinRT smart pointer.
    pub is_mocom: bool,
    /// Marks a `this` pointer for an lvalue-ref-qualified member function.
    pub is_lref: bool,
    /// Marks a `this` pointer for an rvalue-ref-qualified member function.
    pub is_rref: bool,
    #[skip]
    unused: B10,
}

impl_bitfield_codecs!(PointerProperties);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 5]
/// CodeView pointer representation (for example, `Near32` or `Near64`).
pub enum PointerKind {
    /// 16 bit pointer.
    Near16 = 0x00,
    /// 16:16 far pointer.
    Far16 = 0x01,
    /// 16:16 huge pointer.
    Huge16 = 0x02,
    /// Based on segment.
    BasedOnSegment = 0x03,
    /// Based on value of base.
    BasedOnValue = 0x04,
    /// Based on segment value of base.
    BasedOnSegmentValue = 0x05,
    /// Based on address of base.
    BasedOnAddress = 0x06,
    /// Based on segment address of base.
    BasedOnSegmentAddress = 0x07,
    /// Based on type.
    BasedOnType = 0x08,
    /// Based on self.
    BasedOnSelf = 0x09,
    /// 32 bit pointer.
    Near32 = 0x0a,
    /// 16:32 pointer.
    Far32 = 0x0b,
    /// 64 bit pointer.
    Near64 = 0x0c,
}

impl_bitfield_specifier_codecs!(PointerKind);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 3]
/// Mode of a pointer (e.g., pointer, L-value reference, member data pointer).
pub enum PointerMode {
    /// Normal pointer.
    Vanilla = 0x00,
    /// L-value reference.
    LValueReference = 0x01,
    /// Pointer to data member.
    DataMember = 0x02,
    /// Pointer to member function.
    MemberFunction = 0x03,
    /// R-value reference.
    RValueReference = 0x04,
}

impl PointerMode {
    /// Whether this mode denotes a data-member or member-function pointer.
    pub fn is_member_pointer(self) -> bool {
        matches!(self, PointerMode::DataMember | PointerMode::MemberFunction)
    }
}

impl_bitfield_specifier_codecs!(PointerMode);

/// ABI representation of a pointer to a data member or member function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS", id_type = "LittleEndian<u16>")]
pub enum PointerToMemberRepresentation {
    /// Unspecified representation (pre-VC8).
    #[declio(id = "0u16.into()")]
    Unknown,
    /// Data member in a single-inheritance class.
    #[declio(id = "1u16.into()")]
    SingleInheritanceData,
    /// Data member in a multiple-inheritance class.
    #[declio(id = "2u16.into()")]
    MultipleInheritanceData,
    /// Data member in a virtual-inheritance class.
    #[declio(id = "3u16.into()")]
    VirtualInheritanceData,
    /// Most general data-member representation.
    #[declio(id = "4u16.into()")]
    GeneralData,
    /// Member function in a single-inheritance class.
    #[declio(id = "5u16.into()")]
    SingleInheritanceFunction,
    /// Member function in a multiple-inheritance class.
    #[declio(id = "6u16.into()")]
    MultipleInheritanceFunction,
    /// Member function in a virtual-inheritance class.
    #[declio(id = "7u16.into()")]
    VirtualInheritanceFunction,
    /// Most general member-function representation.
    #[declio(id = "8u16.into()")]
    GeneralFunction,
}

#[bitfield(bits = 16)]
#[derive(Debug, Clone, Copy)]
/// Attributes for a modified type (const, volatile, unaligned).
pub struct ModifierProperties {
    /// Is const.
    pub is_const: bool,
    /// Is volatile.
    pub is_volatile: bool,
    /// Is unaligned.
    pub is_unaligned: bool,
    #[skip]
    unused: B13,
}

impl_bitfield_codecs!(ModifierProperties);

#[bitfield(bits = 8)]
#[derive(Debug, Clone, Copy)]
/// Attributes for a function (e.g., constructor, cxx return UDT).
pub struct FunctionProperties {
    /// Returns a C++ UDT.
    pub is_cxx_return_udt: bool,
    /// Is a constructor.
    pub is_constructor: bool,
    /// Is a constructor with virtual bases.
    pub is_constructor_with_virtual_bases: bool,
    #[skip]
    unused: B5,
}

impl_bitfield_codecs!(FunctionProperties);

#[bitfield(bits = 16)]
#[derive(Debug, Clone, Copy)]
/// Properties of a class/struct (e.g., forward reference, scoped, has constructor).
pub struct ClassProperties {
    /// Is packed.
    pub is_packed: bool,
    /// Has constructor or destructor.
    pub has_constructor_or_deconstructor: bool,
    /// Has overloaded operator.
    pub has_overloaded_operator: bool,
    /// Is nested.
    pub is_nested: bool,
    /// Contains nested class.
    pub contains_nested: bool,
    /// Has overloaded assignment operator.
    pub has_overloaded_assignment: bool,
    /// Has conversion operator.
    pub has_conversion: bool,
    /// Is a forward reference.
    pub is_forward_ref: bool,
    /// Is scoped.
    pub is_scoped: bool,
    /// Has a unique name.
    pub has_unique_name: bool,
    /// Is sealed.
    pub is_sealed: bool,
    #[skip]
    unused: B2,
    /// Is intrinsic.
    pub is_intrinsic: bool,
    #[skip]
    unused: B2,
}

impl_bitfield_codecs!(ClassProperties);

#[bitfield(bits = 32)]
#[derive(Debug, Clone, Copy)]
/// V2 layout of class/struct properties.
pub struct ClassPropertiesV2 {
    /// Is packed.
    pub is_packed: bool,
    /// Has constructor or destructor.
    pub has_constructor_or_deconstructor: bool,
    /// Has overloaded operator.
    pub has_overloaded_operator: bool,
    /// Is nested.
    pub is_nested: bool,
    /// Contains nested class.
    pub contains_nested: bool,
    /// Has overloaded assignment operator.
    pub has_overloaded_assignment: bool,
    /// Has conversion operator.
    pub has_conversion: bool,
    /// Is a forward reference.
    pub is_forward_ref: bool,
    /// Is scoped.
    pub is_scoped: bool,
    /// Has a unique name.
    pub has_unique_name: bool,
    /// Is sealed.
    pub is_sealed: bool,
    /// HFA kind (2 bits in cvinfo).
    #[skip]
    hfa: B2,
    /// Is intrinsic.
    pub is_intrinsic: bool,
    /// MoCom UDT kind (2 bits in cvinfo).
    #[skip]
    mocom: B2,
    /// Reserved upper bits.
    #[skip]
    reserved: B16,
}

impl_bitfield_codecs!(ClassPropertiesV2);

#[bitfield(bits = 16)]
#[derive(Debug, Clone, Copy)]
/// Properties of a member (access level, static, virtual).
pub struct MemberProperties {
    /// Access level.
    pub access: MemberAccess,
    /// Kind of method.
    pub method_kind: MethodKind,
    /// Is pseudo.
    pub is_pseudo: bool,
    /// Cannot be inherited.
    pub is_no_inherit: bool,
    /// Cannot be constructed.
    pub is_no_construct: bool,
    /// Is compiler generated.
    pub is_compiler_generated: bool,
    /// Is sealed.
    pub is_sealed: bool,
    #[skip]
    unused: B6,
}

impl_bitfield_codecs!(MemberProperties);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 8]
/// Calling convention of a function (e.g., NearC, ThisCall).
pub enum CallingConvention {
    /// Near C calling convention.
    NearC = 0x00,
    /// Far C calling convention.
    FarC = 0x01,
    /// Near Pascal calling convention.
    NearPascal = 0x02,
    /// Far Pascal calling convention.
    FarPascal = 0x03,
    /// Near Fast calling convention.
    NearFast = 0x04,
    /// Far Fast calling convention.
    FarFast = 0x05,
    /// Near stdcall calling convention.
    NearStdCall = 0x07,
    /// Far stdcall calling convention.
    FarStdCall = 0x08,
    /// Near syscall calling convention.
    NearSysCall = 0x09,
    /// Far syscall calling convention.
    FarSysCall = 0x0a,
    /// thiscall calling convention.
    ThisCall = 0x0b,
    /// MIPS calling convention.
    MipsCall = 0x0c,
    /// Generic calling convention.
    Generic = 0x0d,
    /// Alpha calling convention.
    AlphaCall = 0x0e,
    /// PowerPC calling convention.
    PpcCall = 0x0f,
    /// SuperH calling convention.
    SHCall = 0x10,
    /// ARM calling convention.
    ArmCall = 0x11,
    /// AM33 calling convention.
    AM33Call = 0x12,
    /// TriCore calling convention.
    TriCall = 0x13,
    /// SuperH 5 calling convention.
    SH5Call = 0x14,
    /// M32R calling convention.
    M32RCall = 0x15,
    /// CLR calling convention.
    ClrCall = 0x16,
    /// Inline calling convention.
    Inline = 0x17,
    /// Near vector calling convention.
    NearVector = 0x18,
}

impl_bitfield_specifier_codecs!(CallingConvention);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 16]
/// Type of label (Near or Far).
pub enum LabelType {
    /// Near label.
    Near = 0x0,
    /// Far label.
    Far = 0x4,
}

impl_bitfield_specifier_codecs!(LabelType);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 4]
/// Type of slot in a virtual function table.
pub enum VFTableSlotKind {
    /// 16 bit pointer.
    Near16 = 0x00,
    /// 16:16 far pointer.
    Far16 = 0x01,
    /// This pointer slot.
    This = 0x02,
    /// Outer pointer slot.
    Outer = 0x03,
    /// Meta pointer slot.
    Meta = 0x04,
    /// Near pointer slot.
    Near = 0x05,
    /// Far pointer slot.
    Far = 0x06,
}

impl_bitfield_specifier_codecs!(VFTableSlotKind);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 2]
/// Access level for a class member (Private, Protected, Public).
pub enum MemberAccess {
    /// No access protection.
    None = 0,
    /// Private access.
    Private = 1,
    /// Protected access.
    Protected = 2,
    /// Public access.
    Public = 3,
}

impl_bitfield_specifier_codecs!(MemberAccess);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 3]
/// Kind of a method (Virtual, Static, etc).
pub enum MethodKind {
    /// Normal method.
    Vanilla = 0x00,
    /// Virtual method.
    Virtual = 0x01,
    /// Static method.
    Static = 0x02,
    /// Friend method.
    Friend = 0x03,
    /// Introducing virtual method.
    IntroducingVirtual = 0x04,
    /// Pure virtual method.
    PureVirtual = 0x05,
    /// Pure introducing virtual method.
    PureIntroducingVirtual = 0x06,
}

impl MethodKind {
    /// Whether this method kind carries an introducing-virtual vtable offset.
    pub fn is_introducing(self) -> bool {
        matches!(
            self,
            Self::IntroducingVirtual | Self::PureIntroducingVirtual
        )
    }
}

impl_bitfield_specifier_codecs!(MethodKind);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Specifier)]
#[bits = 32]
/// Supported direct simple-type indices, which need no TPI record.
///
/// This enum does not include the pointer modes encoded in other simple-type
/// indices; converting those indices to `BuiltinType` returns an error.
pub enum BuiltinType {
    /// Void type.
    Void = 0x0003,
    /// Not translated type.
    NotTranslated = 0x0007,
    /// HRESULT type.
    HResult = 0x0008,
    /// Signed char.
    SignedChar = 0x0010,
    /// Unsigned char.
    UnsignedChar = 0x0020,
    /// Narrow char.
    NarrowChar = 0x0070,
    /// Wide char.
    WideChar = 0x0071,
    /// Char16.
    Char16 = 0x007a,
    /// Char32.
    Char32 = 0x007b,
    /// Char8.
    Char8 = 0x007c,

    /// 8-bit signed int.
    I8 = 0x0068,
    /// 8-bit unsigned int.
    U8 = 0x0069,
    /// 16-bit signed short.
    I16Short = 0x0011,
    /// 16-bit unsigned short.
    U16Short = 0x0021,
    /// 16-bit signed int.
    I16 = 0x0072,
    /// 16-bit unsigned int.
    U16 = 0x0073,
    /// 32-bit signed long.
    I32Long = 0x0012,
    /// 32-bit unsigned long.
    U32Long = 0x0022,
    /// 32-bit signed int.
    I32 = 0x0074,
    /// 32-bit unsigned int.
    U32 = 0x0075,
    /// 64-bit signed quad.
    I64Quad = 0x0013,
    /// 64-bit unsigned quad.
    U64Quad = 0x0023,
    /// 64-bit signed int.
    I64 = 0x0076,
    /// 64-bit unsigned int.
    U64 = 0x0077,
    /// 128-bit signed oct.
    I128Oct = 0x0014,
    /// 128-bit unsigned oct.
    U128Oct = 0x0024,
    /// 128-bit signed int.
    I128 = 0x0078,
    /// 128-bit unsigned int.
    U128 = 0x0079,

    /// 16-bit float.
    F16 = 0x0046,
    /// 32-bit float.
    F32 = 0x0040,
    /// 32-bit float with partial precision.
    F32PartialPrecision = 0x0045,
    /// 48-bit float.
    F48 = 0x0044,
    /// 64-bit float.
    F64 = 0x0041,
    /// 80-bit float.
    F80 = 0x0042,
    /// 128-bit float.
    F128 = 0x0043,

    /// 16-bit complex.
    Complex16 = 0x0056,
    /// 32-bit complex.
    Complex32 = 0x0050,
    /// 32-bit complex with partial precision.
    Complex32PartialPrecision = 0x0055,
    /// 48-bit complex.
    Complex48 = 0x0054,
    /// 64-bit complex.
    Complex64 = 0x0051,
    /// 80-bit complex.
    Complex80 = 0x0052,
    /// 128-bit complex.
    Complex128 = 0x0053,

    /// 8-bit boolean.
    Bool8 = 0x0030,
    /// 16-bit boolean.
    Bool16 = 0x0031,
    /// 32-bit boolean.
    Bool32 = 0x0032,
    /// 64-bit boolean.
    Bool64 = 0x0033,
    /// 128-bit boolean.
    Bool128 = 0x0034,
}

impl_bitfield_specifier_codecs!(BuiltinType);

impl From<BuiltinType> for TypeIndex {
    fn from(tp: BuiltinType) -> Self {
        TypeIndex::try_from(tp as u32).unwrap()
    }
}

/// The index is not one of the direct simple types represented by `BuiltinType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("type index is not a direct built-in simple type")]
pub struct NonBuiltinType;

impl TryFrom<TypeIndex> for BuiltinType {
    type Error = NonBuiltinType;

    fn try_from(value: TypeIndex) -> Result<Self, Self::Error> {
        BuiltinType::from_bytes(u32::from(value)).map_err(|_| NonBuiltinType)
    }
}
