use super::{ResolvedDebug, attribute::Attribute, types};
use crate::resolution::Resolution;
use std::borrow::Cow;

/// Specifies the variance of a generic parameter.
///
/// See ECMA-335, II.9.3 (page 139) for more information.
#[derive(Debug, Copy, Clone)]
pub enum Variance {
    /// The parameter is invariant.
    Invariant,
    /// The parameter is covariant (marked with `+` in ILAsm, `out` in C#).
    Covariant,
    /// The parameter is contravariant (marked with `-` in ILAsm, `in` in C#).
    Contravariant,
}

/// Represents special constraints on a generic parameter.
///
/// Conceptually, these correspond to generic constraint semantics (reference-type,
/// value-type, and default-constructor constraints) and rely on generic argument
/// assignability rules (ECMA-335, I.8.7.3).
///
/// C# constraint syntax reference:
/// <https://learn.microsoft.com/dotnet/csharp/programming-guide/generics/constraints-on-type-parameters>
///
/// For the physical metadata encoding, see ECMA-335, II.22.20 (page 229).
#[derive(Debug, Copy, Clone, Default)]
pub struct SpecialConstraint {
    /// If true, the parameter must be a reference type (`class` constraint in C#).
    pub reference_type: bool,
    /// If true, the parameter must be a value type (`struct` constraint in C#).
    pub value_type: bool,
    /// If true, the parameter must have a public parameterless constructor (`new()` constraint in C#).
    pub has_default_constructor: bool,
    /// If true, the argument may be a by-ref-like type (`allows ref struct` in C#). Unlike the other
    /// members, this widens the set of accepted arguments.
    ///
    /// Not part of ECMA-335 6th edition; .NET 9 added it as `GenericParameterAttributes.AllowByRefLike` (0x0020).
    pub allow_by_ref_like: bool,
}
impl SpecialConstraint {
    /// Returns true if no special constraints are set.
    pub fn is_empty(&self) -> bool {
        !(self.reference_type || self.value_type || self.has_default_constructor || self.allow_by_ref_like)
    }
}

/// A type constraint on a generic parameter.
///
/// Conceptually, this requires the generic argument to derive from or implement the
/// specified constraint type according to assignment compatibility (ECMA-335, I.8.7.3).
///
/// For the physical metadata encoding, see ECMA-335, II.22.21 (page 230).
#[derive(Debug, Clone)]
pub struct Constraint<'a, ConstraintType> {
    /// All attributes present on the generic parameter's constraint.
    pub attributes: Vec<Attribute<'a>>,
    /// Custom type modifiers associated with the constraint type.
    pub custom_modifiers: Vec<types::CustomTypeModifier>,
    /// The type that the generic parameter must derive from or implement.
    pub constraint_type: ConstraintType,
}

/// A generic parameter for a type or method.
///
/// This semantic model captures generic parameter names, variance, and constraints as used by
/// .NET languages and the runtime:
/// <https://learn.microsoft.com/dotnet/standard/generics/>
///
/// For the physical metadata encoding, see ECMA-335, II.22.20 (page 229).
#[derive(Debug, Clone)]
pub struct Generic<'a, ConstraintType> {
    /// All attributes present on the generic parameter's declaration.
    pub attributes: Vec<Attribute<'a>>,
    /// Name of the generic parameter.
    pub name: Cow<'a, str>,
    /// Variance of the generic parameter.
    pub variance: Variance,
    /// Special constraints (reference, value, or default constructor) on the parameter.
    pub special_constraint: SpecialConstraint,
    /// Type constraints (base classes or interfaces) on the parameter.
    pub type_constraints: Vec<Constraint<'a, ConstraintType>>,
}

impl<'a, T> Generic<'a, T> {
    pub fn new(name: impl Into<Cow<'a, str>>) -> Self {
        Self {
            attributes: vec![],
            name: name.into(),
            variance: Variance::Invariant,
            special_constraint: SpecialConstraint::default(),
            type_constraints: vec![],
        }
    }
}

pub type Type<'a> = Generic<'a, types::MemberType>;
pub type Method<'a> = Generic<'a, types::MethodType>;

impl<T: ResolvedDebug> ResolvedDebug for Vec<Generic<'_, T>> {
    fn show(&self, _: &Resolution) -> String {
        use std::fmt::Write;

        let mut buf = String::new();

        if !self.is_empty() {
            write!(
                buf,
                "<{}>",
                self.iter().map(|p| p.name.as_ref()).collect::<Vec<&str>>().join(", ")
            )
            .unwrap();
        }

        buf
    }
}

pub fn show_constraints<T: ResolvedDebug>(v: &[Generic<'_, T>], res: &Resolution) -> Option<String> {
    if v.iter()
        .any(|g| !(g.special_constraint.is_empty() && g.type_constraints.is_empty()))
    {
        Some(
            v.iter()
                .map(|g| {
                    let mut constraints = Vec::new();
                    if g.special_constraint.reference_type {
                        constraints.push("class".to_string());
                    }
                    if g.special_constraint.value_type {
                        constraints.push("struct".to_string());
                    }
                    if g.special_constraint.has_default_constructor {
                        constraints.push("new()".to_string());
                    }
                    constraints.extend(g.type_constraints.iter().map(|t| t.constraint_type.show(res)));
                    if g.special_constraint.allow_by_ref_like {
                        constraints.push("allows ref struct".to_string());
                    }

                    if constraints.is_empty() {
                        String::new()
                    } else {
                        format!("where {} : {}", g.name, constraints.join(", "))
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        )
    } else {
        None
    }
}
