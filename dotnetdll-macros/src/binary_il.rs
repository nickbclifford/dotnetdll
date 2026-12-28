use std::collections::HashMap;

use proc_macro2::{Ident, Span, TokenStream};
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{Field, Fields, Result, Token, Variant, braced};

// separate prefix and normal instruction declarations
pub struct Instructions {
    prefixes: Vec<Variant>,
    normal: Vec<Variant>,
}

mod kw {
    syn::custom_keyword!(prefixes);
}

impl Parse for Instructions {
    fn parse(input: ParseStream) -> Result<Self> {
        input.parse::<kw::prefixes>()?;

        let prefix_in;
        braced!(prefix_in in input);

        type InstrVariant = Punctuated<Variant, Token![,]>;
        let prefixes: InstrVariant = prefix_in.parse_terminated(Variant::parse, Token![,])?;
        let rest: InstrVariant = input.parse_terminated(Variant::parse, Token![,])?;

        Ok(Instructions {
            prefixes: prefixes.into_iter().collect(),
            normal: rest.into_iter().collect(),
        })
    }
}

// identifiers inside the #[target] attribute, wildcards are followed by a *
enum TargetIdent {
    Normal(Ident),
    Wildcard(Ident),
}

impl Parse for TargetIdent {
    fn parse(input: ParseStream) -> Result<Self> {
        let ident = input.parse()?;
        Ok(if input.lookahead1().peek(Token![*]) {
            input.parse::<Token![*]>()?;
            TargetIdent::Wildcard(ident)
        } else {
            TargetIdent::Normal(ident)
        })
    }
}

struct TargetAttribute(Vec<TargetIdent>);

impl Parse for TargetAttribute {
    fn parse(input: ParseStream) -> Result<Self> {
        let ids: Punctuated<TargetIdent, Token![,]> = input.parse_terminated(TargetIdent::parse, Token![,])?;
        Ok(TargetAttribute(ids.into_iter().collect()))
    }
}

pub fn instructions(Instructions { prefixes, normal }: Instructions) -> TokenStream {
    // extract fields from a variant
    fn fields(v: &Variant) -> Vec<Field> {
        match &v.fields {
            // it doesn't make sense for these instructions to have named fields
            Fields::Named(_) => panic!("enum variant {} cannot have named fields", v.ident),
            // clone because we need them to have a lifetime beyond that of the variant
            Fields::Unnamed(u) => u.unnamed.iter().map(Field::clone).collect(),
            Fields::Unit => vec![],
        }
    }

    // mapping from a variant's name to its owned fields, reused quite often
    type FieldsMap = HashMap<Ident, Vec<Field>>;

    // given a prefix variant and valid suffix targets, get fields from src_map and build combinations in dest_map
    fn build_targets(src_map: &FieldsMap, dest_map: &mut FieldsMap, prefix: &Variant, targets: Vec<TargetIdent>) {
        let mut result: Vec<Ident> = vec![];

        for t in targets {
            match t {
                TargetIdent::Normal(i) => result.push(i),
                TargetIdent::Wildcard(i) => result.extend(
                    // all identifiers that start with the given identifier
                    // e.g. Ldelem* matches Ldelem(Token) but also LdelemI1 and LdelemR4
                    src_map
                        .keys()
                        .filter(|k| k.to_string().starts_with(&i.to_string()))
                        .map(Ident::clone),
                ),
            }
        }

        for t in result {
            let t_str = t.to_string();

            // cannot be bothered to generalize this
            // Unaligned cannot be composed with Volatile for these instructions
            // ECMA-335, III.2.6 (page 322)
            if prefix.ident == "Unaligned" && (t_str.contains("Ldsfld") || t_str.contains("Stsfld")) {
                continue;
            }

            let new_name = format_ident!("{}{}", prefix.ident, t_str);
            let mut new_fields = fields(prefix);
            new_fields.extend(src_map[&t].clone());
            dest_map.insert(new_name, new_fields);
        }
    }

    let normal_map: FieldsMap = normal.iter().map(|v| (v.ident.clone(), fields(v))).collect();

    let mut prefixes_map = FieldsMap::new();

    for v in &prefixes {
        let t_attr = v.attrs.iter().find(|a| a.path().is_ident("target")).unwrap();
        let TargetAttribute(targets) = t_attr.parse_args().unwrap();

        build_targets(&normal_map, &mut prefixes_map, v, targets);
    }

    // must be done after first pass of prefixing is complete
    let mut composed_map = FieldsMap::new();

    for v in &prefixes {
        if let Some(c_attr) = v.attrs.iter().find(|a| a.path().is_ident("compose")) {
            let TargetAttribute(mut targets) = c_attr.parse_args().unwrap();
            // Preserve the original single-name prefix matching behavior.
            if let [TargetIdent::Normal(id)] = targets.as_slice() {
                targets = vec![TargetIdent::Wildcard(id.clone())];
            }
            build_targets(&prefixes_map, &mut composed_map, v, targets);
        }
    }

    // builds unit variant if no fields, else builds tuple variant
    // impl IntoIterator avoids unnecessary Vec construction
    // impl ToTokens allows for usage with both variant definition and construction
    fn make_variant(id: &Ident, iter: impl IntoIterator<Item = impl quote::ToTokens>) -> TokenStream {
        let mut peek = iter.into_iter().peekable();
        if peek.peek().is_none() {
            quote! { #id }
        } else {
            quote! { #id(#(#peek),*) }
        }
    }

    // build parameters with simple indexes
    fn build_ident(c: char) -> impl FnMut(usize) -> Ident {
        move |i| format_ident!("{}{}", c, i)
    }

    // builds a sorted iterator of variants
    // they look much better in docs when sorted
    fn build_sorted_variants(map: &FieldsMap) -> impl Iterator<Item = TokenStream> + '_ {
        let mut sorted: Vec<_> = map.iter().collect();
        sorted.sort_by_key(|e| e.0);
        sorted.into_iter().map(|(i, f)| make_variant(i, f))
    }

    let normal_variants = build_sorted_variants(&normal_map);
    let prefix_variants = build_sorted_variants(&prefixes_map);
    let compose_variants = build_sorted_variants(&composed_map);

    let mut parses = vec![];
    let mut extended_parses = vec![];

    let mut base_sizes = HashMap::new();

    let mut writes = HashMap::new();

    for v in &normal {
        let (_, byte) = v.discriminant.as_ref().unwrap();
        let id = &v.ident;

        let fields = &normal_map[id];
        let num_fields = fields.len();

        // construct variant with InstructionField trait impl
        let parse = make_variant(
            id,
            fields.iter().map(|_| quote! { InstructionField::parse(from, offset)? }),
        );

        let byte_writer = quote! { (#byte as u8) };

        // put match arm in correct bucket
        let (size, bucket, mut to_write) = if v.attrs.iter().any(|a| a.path().is_ident("extended")) {
            (2_usize, &mut extended_parses, vec![quote! { 0xFE_u8 }, byte_writer])
        } else {
            (1_usize, &mut parses, vec![byte_writer])
        };

        // build identifiers for the variant's fields
        let field_idents: Vec<_> = (0..num_fields).map(build_ident('n')).collect();
        to_write.extend(field_idents.iter().map(|i| quote! { #i }));

        writes.insert(id.clone(), (field_idents, to_write));

        bucket.push(quote! { #byte => Instruction::#parse });

        base_sizes.insert(id.clone(), (size, num_fields));
    }

    // No instruction accepts the same prefix twice (ECMA-335, III.2), so a longer run than one of
    // each is malformed. Stopping there bounds the recursion below, whatever the input.
    let max_prefixes = prefixes.len();

    // constructing prefix variants is a lot more complicated
    let prefix_parses = prefixes.iter().map(|v| {
        let (_, byte) = v.discriminant.as_ref().unwrap();
        let prefix_name = v.ident.to_string();

        let prefix_bindings: Vec<_> = (0..fields(v).len()).map(build_ident('p')).collect();

        // builds match arms for each valid suffix
        // the Vec construction is necessary to avoid lifetime problems
        let build_suffixes = |input_map: &FieldsMap, suffix_lookup: &FieldsMap| -> Vec<_> {
            input_map
                .keys()
                .filter_map(|id| {
                    let variant_name = id.to_string();
                    // only build for the current prefix
                    if let Some(bare) = variant_name.strip_prefix(&prefix_name) {
                        // remove the prefix name from the full variant to get the suffix name
                        let bare_ident = Ident::new(bare, Span::call_site());

                        // lookup number of fields on the suffix, build bindings for them
                        let field_bindings: Vec<_> =
                            (0..suffix_lookup[&bare_ident].len()).map(build_ident('f')).collect();

                        let left = make_variant(&bare_ident, field_bindings.iter());
                        // concat all the bindings together to build the final instruction
                        let right = make_variant(id, prefix_bindings.iter().chain(field_bindings.iter()));
                        Some(quote! {
                            Instruction::#left => Instruction::#right
                        })
                    } else {
                        None
                    }
                })
                .collect()
        };

        let normal_suffixes = build_suffixes(&prefixes_map, &normal_map);
        let composed_suffixes = build_suffixes(&composed_map, &prefixes_map);

        quote! {
            // match arm inside 0xFE, checks prefix byte
            #byte => {
                if prefixes == #max_prefixes {
                    return Err(scroll::Error::Custom(format!(
                        "more than {} prefixes before one instruction",
                        #max_prefixes
                    )));
                }
                // if it has any parameters, parse them here
                #(
                    let #prefix_bindings = InstructionField::parse(from, offset)?;
                )*
                // parse the rest of the instruction, which can start with another prefix
                let (suffix, size) = Self::parse_after_prefixes(&from[*offset..], prefixes + 1)?;
                *offset += size;
                match suffix {
                    // check all valid suffixes
                    #(#normal_suffixes,)*
                    #(#composed_suffixes,)*
                    bad => {
                        return Err(scroll::Error::Custom(format!(
                            "bad suffix instruction {:?} for prefix {}",
                            bad,
                            stringify!(#prefix_name)
                        )))
                    }
                }
            }
        }
    });

    let mut build_sizes = |prefix_name: &str, input_map: &FieldsMap| {
        // same logic for ident matching as parse building
        for (id, fields) in input_map.iter() {
            let variant_name = id.to_string();
            if let Some(bare) = variant_name.strip_prefix(prefix_name) {
                let bare_ident = Ident::new(bare, Span::call_site());

                let (suffix_size, _) = base_sizes[&bare_ident];
                base_sizes.insert(id.clone(), (2 + suffix_size, fields.len()));
            }
        }
    };

    // single prefix sizes
    for v in &prefixes {
        build_sizes(&v.ident.to_string(), &prefixes_map);
    }
    // composed prefix sizes (requires single prefixes)
    for v in &prefixes {
        build_sizes(&v.ident.to_string(), &composed_map);
    }

    let bytesize = base_sizes.into_iter().map(|(id, (base_size, num_fields))| {
        let fields: Vec<_> = (0..num_fields).map(build_ident('f')).collect();
        let var = make_variant(&id, fields.iter());

        // include the base instruction size, then the bytesize of each field
        let sizes = std::iter::once(quote! { #base_size }).chain(fields.into_iter().map(|f| quote! { #f.bytesize() }));
        // join with pluses to add
        quote! { Instruction::#var => #(#sizes)+* }
    });

    let mut build_writes = |prefix: &Variant, input_map: &FieldsMap| {
        let prefix_name = prefix.ident.to_string();
        let (_, byte) = prefix.discriminant.as_ref().unwrap();
        let num_fields = fields(prefix).len();

        // ditto
        for (id, _) in input_map.iter() {
            let variant_name = id.to_string();
            if let Some(bare) = variant_name.strip_prefix(&prefix_name) {
                let bare_ident = Ident::new(bare, Span::call_site());

                let (suffix_fields, suffix_to_write) = &writes[&bare_ident];

                let prefix_fields: Vec<_> = (0..num_fields).map(build_ident('p')).collect();

                let mut to_write = vec![quote! { 0xFEu8 }, quote! { (#byte as u8) }];
                to_write.extend(prefix_fields.iter().map(|i| quote! { #i }));
                // clone because we want to repeat what's in the suffix
                to_write.extend(suffix_to_write.iter().map(Clone::clone));

                let all_fields = prefix_fields
                    .into_iter()
                    // clone because we want the same idents
                    .chain(suffix_fields.iter().map(Clone::clone))
                    .collect();

                writes.insert(id.clone(), (all_fields, to_write));
            }
        }
    };

    // single prefix writes
    for v in &prefixes {
        build_writes(v, &prefixes_map);
    }
    // composed prefix writes (requires single prefixes)
    for v in &prefixes {
        build_writes(v, &composed_map);
    }

    let write_matches = writes.into_iter().map(|(id, (fields, to_write))| {
        let var = make_variant(&id, fields);
        quote! { Instruction::#var => { #( #to_write.write(into, offset)?; )* } }
    });

    // builds type names for InstructionField impls
    let nums = ["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64"]
        .iter()
        .map(|n| Ident::new(n, Span::call_site()));

    quote! {
        use scroll::{Pread, Pwrite};
        use std::mem::size_of;

        // types are really hard to deal with in macros
        // it's easiest to just use a private trait instead for this kind of dispatch

        trait InstructionField: Sized {
            fn parse(from: &[u8], offset: &mut usize) -> scroll::Result<Self>;
            fn write(self, into: &mut scroll_buffer::DynamicBuffer, offset: &mut usize) -> scroll::Result<()>;
            fn bytesize(&self) -> usize;
        }

        #(
            impl InstructionField for #nums {
                fn parse(from: &[u8], offset: &mut usize) -> scroll::Result<Self> {
                    from.gread_with(offset, scroll::LE)
                }

                fn write(self, into: &mut scroll_buffer::DynamicBuffer, offset: &mut usize) -> scroll::Result<()> {
                    into.gwrite_with(self, offset, scroll::LE)?;
                    Ok(())
                }

                fn bytesize(&self) -> usize {
                    size_of::<Self>()
                }
            }
        )*

        impl InstructionField for Token {
            fn parse(from: &[u8], offset: &mut usize) -> scroll::Result<Self> {
                let (tok, size) = <Token as scroll::ctx::TryFromCtx>::try_from_ctx(&from[*offset..], ())
                    .map_err(|e| scroll::Error::Custom(e.to_string()))?;
                *offset += size;
                Ok(tok)
            }

            fn write(self, into: &mut scroll_buffer::DynamicBuffer, offset: &mut usize) -> scroll::Result<()> {
                into.gwrite(self, offset)?;
                Ok(())
            }

            fn bytesize(&self) -> usize {
                4
            }
        }

        // the Switch instruction is the only usage of this
        impl InstructionField for Vec<i32> {
            fn parse(from: &[u8], offset: &mut usize) -> scroll::Result<Self> {
                let num: u32 = from.gread_with(offset, scroll::LE)?;
                // The count is not trusted: the whole table has to be there before it is allocated.
                let size = (num as usize).saturating_mul(size_of::<i32>());
                let len = from.len() - *offset;
                if size > len {
                    return Err(scroll::Error::TooBig { size, len });
                }
                let mut result = vec![0i32; num as usize];
                from.gread_inout_with(offset, &mut result, scroll::LE)?;
                Ok(result)
            }

            fn write(self, into: &mut scroll_buffer::DynamicBuffer, offset: &mut usize) -> scroll::Result<()> {
                into.gwrite_with(self.len() as u32, offset, scroll::LE)?;
                for i in self {
                    into.gwrite_with(i, offset, scroll::LE)?;
                }
                Ok(())
            }

            fn bytesize(&self) -> usize {
                size_of::<u32>() + (self.len() * size_of::<i32>())
            }
        }

        #[derive(Debug)]
        pub enum Instruction {
            #(#normal_variants,)*
            #(#prefix_variants,)*
            #(#compose_variants),*
        }

        impl Instruction {
            pub fn bytesize(&self) -> usize {
                match self {
                    #(#bytesize),*
                }
            }

            // `prefixes` is the number of prefixes already read for this instruction
            fn parse_after_prefixes(from: &[u8], prefixes: usize) -> scroll::Result<(Self, usize)> {
                let offset = &mut 0;

                let val = match from.gread_with::<u8>(offset, scroll::LE)? {
                    // single-byte instructions
                    #(#parses,)*
                    0xFE => match from.gread_with::<u8>(offset, scroll::LE)? {
                        // instructions that use the 0xFE extended range
                        #(#extended_parses,)*
                        // constructed prefixed instructions
                        #(#prefix_parses,)*
                        bad => {
                            return Err(scroll::Error::Custom(format!(
                                "unknown extended opcode 0xFE {:#04x}",
                                bad
                            )))
                        }
                    },
                    bad => {
                        return Err(scroll::Error::Custom(format!("unknown opcode {:#04x}", bad)))
                    }
                };

                Ok((val, *offset))
            }
        }

        impl scroll::ctx::TryFromCtx<'_> for Instruction {
            type Error = scroll::Error;

            fn try_from_ctx(from: &[u8], (): ()) -> Result<(Self, usize), Self::Error> {
                Self::parse_after_prefixes(from, 0)
            }
        }
        impl scroll::ctx::TryIntoCtx<(), scroll_buffer::DynamicBuffer> for Instruction {
            type Error = scroll::Error;

            fn try_into_ctx(self, into: &mut scroll_buffer::DynamicBuffer, (): ()) -> Result<usize, Self::Error> {
                let offset = &mut 0;

                match self {
                    #(#write_matches),*
                }

                Ok(*offset)
            }
        }
    }
}
