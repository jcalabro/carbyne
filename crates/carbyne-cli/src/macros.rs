//! Zero-allocation declarative CLI macros: [`cli_args!`], [`cli_commands!`], and [`cli_value!`].

// ============================================================================
// `cli_value!` — Static-Memory Value Enum (`FromCliValue`)
// ============================================================================

/// Declares a unit enum that implements [`crate::FromCliValue`] with zero heap allocation.
///
/// Variant names default to lowercase `kebab-case` (e.g. `FastOpt` -> `"fast-opt"`).
/// Override with `#[value(name = "...", alias = "...")]`.
#[macro_export]
macro_rules! cli_value {
    (
        $( #[ $($enum_attr:tt)* ] )*
        $vis:vis enum $name:ident {
            $(
                $( #[ $($var_attr:tt)* ] )*
                $var:ident
            ),* $(,)?
        }
    ) => {
        $crate::__cli_value_split_enum_attrs! {
            attrs: [ $( [ $($enum_attr)* ] )* ],
            kept: [],
            value_name: [ auto ],
            vis: $vis,
            name: $name,
            variants: [ $( { attrs: [ $( [ $($var_attr)* ] )* ], ident: $var } )* ],
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_value_split_enum_attrs {
    (
        attrs: [],
        kept: [ $( [ $($kept:tt)* ] )* ],
        value_name: $vname:tt,
        vis: $vis:vis,
        name: $name:ident,
        variants: $variants:tt,
    ) => {
        $crate::__cli_value_parse_variants! {
            kept: [ $( [ $($kept)* ] )* ],
            value_name: $vname,
            vis: $vis,
            name: $name,
            rem: $variants,
            parsed: [],
        }
    };
    (
        attrs: [ [ value ( value_name = $vn:literal $(,)? ) ] $( $rest:tt )* ],
        kept: $kept:tt,
        value_name: $old:tt,
        vis: $vis:vis,
        name: $name:ident,
        variants: $variants:tt,
    ) => {
        $crate::__cli_value_split_enum_attrs! {
            attrs: [ $( $rest )* ],
            kept: $kept,
            value_name: [ custom($vn) ],
            vis: $vis,
            name: $name,
            variants: $variants,
        }
    };
    (
        attrs: [ [ $($other:tt)* ] $( $rest:tt )* ],
        kept: [ $( $kept:tt )* ],
        value_name: $vname:tt,
        vis: $vis:vis,
        name: $name:ident,
        variants: $variants:tt,
    ) => {
        $crate::__cli_value_split_enum_attrs! {
            attrs: [ $( $rest )* ],
            kept: [ $( $kept )* [ $($other)* ] ],
            value_name: $vname,
            vis: $vis,
            name: $name,
            variants: $variants,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_value_parse_variants {
    (
        kept: $kept:tt,
        value_name: $vname:tt,
        vis: $vis:vis,
        name: $name:ident,
        rem: [],
        parsed: $parsed:tt,
    ) => {
        $crate::__cli_value_emit! {
            kept: $kept,
            value_name: $vname,
            vis: $vis,
            name: $name,
            variants: $parsed,
        }
    };
    (
        kept: $kept:tt,
        value_name: $vname:tt,
        vis: $vis:vis,
        name: $name:ident,
        rem: [ { attrs: $vattrs:tt, ident: $var:ident } $( $rest:tt )* ],
        parsed: $parsed:tt,
    ) => {
        $crate::__cli_value_split_vattrs! {
            vattrs: $vattrs,
            vkept: [],
            vname_opt: [ auto ],
            aliases: [],
            ctx: {
                kept: $kept,
                value_name: $vname,
                vis: $vis,
                name: $name,
                var: $var,
                rem: [ $( $rest )* ],
                parsed: $parsed,
            },
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_value_split_vattrs {
    (
        vattrs: [],
        vkept: $vkept:tt,
        vname_opt: $vname_opt:tt,
        aliases: $aliases:tt,
        ctx: {
            kept: $kept:tt,
            value_name: $vname:tt,
            vis: $vis:vis,
            name: $name:ident,
            var: $var:ident,
            rem: $rem:tt,
            parsed: [ $( $parsed:tt )* ],
        },
    ) => {
        $crate::__cli_value_parse_variants! {
            kept: $kept,
            value_name: $vname,
            vis: $vis,
            name: $name,
            rem: $rem,
            parsed: [
                $( $parsed )*
                {
                    kept: $vkept,
                    ident: $var,
                    canonical: $vname_opt,
                    aliases: $aliases,
                }
            ],
        }
    };
    (
        vattrs: [ [ value ( $($opts:tt)* ) ] $( $rest:tt )* ],
        vkept: $vkept:tt,
        vname_opt: $vname_opt:tt,
        aliases: $aliases:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_value_parse_vopts! {
            opts: [ $($opts)* ],
            vattrs_rest: [ $( $rest )* ],
            vkept: $vkept,
            vname_opt: $vname_opt,
            aliases: $aliases,
            ctx: $ctx,
        }
    };
    (
        vattrs: [ [ $($other:tt)* ] $( $rest:tt )* ],
        vkept: [ $( $vkept:tt )* ],
        vname_opt: $vname_opt:tt,
        aliases: $aliases:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_value_split_vattrs! {
            vattrs: [ $( $rest )* ],
            vkept: [ $( $vkept )* [ $($other)* ] ],
            vname_opt: $vname_opt,
            aliases: $aliases,
            ctx: $ctx,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_value_parse_vopts {
    (
        opts: [],
        vattrs_rest: $vattrs_rest:tt,
        vkept: $vkept:tt,
        vname_opt: $vname_opt:tt,
        aliases: $aliases:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_value_split_vattrs! {
            vattrs: $vattrs_rest,
            vkept: $vkept,
            vname_opt: $vname_opt,
            aliases: $aliases,
            ctx: $ctx,
        }
    };
    (
        opts: [ name = $n:literal $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt,
        vkept: $vkept:tt,
        vname_opt: $old:tt,
        aliases: $aliases:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_value_parse_vopts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest,
            vkept: $vkept,
            vname_opt: [ custom($n) ],
            aliases: $aliases,
            ctx: $ctx,
        }
    };
    (
        opts: [ alias = $a:literal $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt,
        vkept: $vkept:tt,
        vname_opt: $vname_opt:tt,
        aliases: [ $( $al:literal )* ],
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_value_parse_vopts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest,
            vkept: $vkept,
            vname_opt: $vname_opt,
            aliases: [ $( $al )* $a ],
            ctx: $ctx,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_pascal_name {
    ([ custom($n:literal) ], $ident:ident) => {
        $n
    };
    ([ auto ], $ident:ident) => {{
        const __CLI_BYTES: &[u8] = &$crate::__private::pascal_to_kebab::<
            { $crate::__private::pascal_kebab_len(::core::stringify!($ident)) },
        >(::core::stringify!($ident));
        $crate::__private::str_from_utf8(__CLI_BYTES)
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_value_name_opt {
    ([ custom($n:literal) ]) => {
        $n
    };
    ([ auto ]) => {
        "VAL"
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_value_emit {
    (
        kept: [ $( [ $($kept:tt)* ] )* ],
        value_name: $vname:tt,
        vis: $vis:vis,
        name: $name:ident,
        variants: [
            $(
                {
                    kept: [ $( [ $($vkept:tt)* ] )* ],
                    ident: $var:ident,
                    canonical: $canon:tt,
                    aliases: [ $( $alias:literal )* ],
                }
            )*
        ],
    ) => {
        $( #[ $($kept)* ] )*
        $vis enum $name {
            $(
                $( #[ $($vkept)* ] )*
                $var,
            )*
        }

        impl<'__cli> $crate::FromCliValue<'__cli> for $name {
            const EXPECTED: &'static str = {
                const __CLI_CHOICES: &[&str] = &[
                    $( $crate::__cli_pascal_name!($canon, $var), )*
                ];
                const __CLI_EXP_BYTES: &[u8] = &$crate::__private::join_choices::<
                    { $crate::__private::join_choices_len(__CLI_CHOICES) },
                >(__CLI_CHOICES);
                $crate::__private::str_from_utf8(__CLI_EXP_BYTES)
            };

            const VALUE_NAME: &'static str = $crate::__cli_value_name_opt!($vname);

            #[allow(unused_variables)]
            fn from_cli_value(__cli_bytes: &'__cli [u8]) -> ::core::option::Option<Self> {
                $(
                    {
                        const __CLI_CANON: &str = $crate::__cli_pascal_name!($canon, $var);
                        if __cli_bytes == __CLI_CANON.as_bytes()
                            $( || __cli_bytes == $alias.as_bytes() )*
                        {
                            return ::core::option::Option::Some(Self::$var);
                        }
                    }
                )*
                ::core::option::Option::None
            }
        }
    };
}

// ============================================================================
// `cli_commands!` — Static-Memory Subcommand Enum (`CliSubcommand`)
// ============================================================================

/// Declares a subcommand enum implementing [`crate::CliSubcommand`] with zero heap allocation.
///
/// Supports unit variants (`Status`) and tuple variants wrapping a [`cli_args!`] struct
/// (`Serve(ServeArgs<'a>)`). Variant names default to lowercase `kebab-case`; customize with
/// `#[command(name = "...", about = "...", alias = "...", version = "...", hidden)]`.
#[macro_export]
macro_rules! cli_commands {
    (
        $( #[ $($enum_attr:tt)* ] )*
        $vis:vis enum $name:ident < $lt:lifetime > {
            $($body:tt)*
        }
    ) => {
        $crate::__cli_cmd_parse_variants! {
            enum_attrs: [ $( [ $($enum_attr)* ] )* ],
            vis: $vis,
            name: $name,
            lt: [ $lt ],
            rem: [ $($body)* ],
            parsed: [],
        }
    };
    (
        $( #[ $($enum_attr:tt)* ] )*
        $vis:vis enum $name:ident {
            $($body:tt)*
        }
    ) => {
        $crate::__cli_cmd_parse_variants! {
            enum_attrs: [ $( [ $($enum_attr)* ] )* ],
            vis: $vis,
            name: $name,
            lt: [],
            rem: [ $($body)* ],
            parsed: [],
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_cmd_parse_variants {
    (
        enum_attrs: $eattrs:tt,
        vis: $vis:vis,
        name: $name:ident,
        lt: $lt:tt,
        rem: [],
        parsed: $parsed:tt,
    ) => {
        $crate::__cli_cmd_emit! {
            enum_attrs: $eattrs,
            vis: $vis,
            name: $name,
            lt: $lt,
            variants: $parsed,
        }
    };
    (
        enum_attrs: $eattrs:tt,
        vis: $vis:vis,
        name: $name:ident,
        lt: $lt:tt,
        rem: [ $( #[ $($vattr:tt)* ] )* $var:ident ( $vty:ty ) $( , $($rest:tt)* )? ],
        parsed: $parsed:tt,
    ) => {
        $crate::__cli_cmd_split_vattrs! {
            vattrs: [ $( [ $($vattr)* ] )* ],
            vkept: [],
            vdocs: [],
            cname: [ auto ],
            about: [ auto ],
            version: [ none ],
            aliases: [],
            hidden: false,
            ctx: {
                enum_attrs: $eattrs,
                vis: $vis,
                name: $name,
                lt: $lt,
                var: $var,
                payload: [ ($vty) ],
                rem: [ $( $($rest)* )? ],
                parsed: $parsed,
            },
        }
    };
    (
        enum_attrs: $eattrs:tt,
        vis: $vis:vis,
        name: $name:ident,
        lt: $lt:tt,
        rem: [ $( #[ $($vattr:tt)* ] )* $var:ident $( , $($rest:tt)* )? ],
        parsed: $parsed:tt,
    ) => {
        $crate::__cli_cmd_split_vattrs! {
            vattrs: [ $( [ $($vattr)* ] )* ],
            vkept: [],
            vdocs: [],
            cname: [ auto ],
            about: [ auto ],
            version: [ none ],
            aliases: [],
            hidden: false,
            ctx: {
                enum_attrs: $eattrs,
                vis: $vis,
                name: $name,
                lt: $lt,
                var: $var,
                payload: [],
                rem: [ $( $($rest)* )? ],
                parsed: $parsed,
            },
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_cmd_split_vattrs {
    (
        vattrs: [],
        vkept: $vkept:tt,
        vdocs: $vdocs:tt,
        cname: $cname:tt,
        about: $about:tt,
        version: $version:tt,
        aliases: $aliases:tt,
        hidden: $hidden:tt,
        ctx: {
            enum_attrs: $eattrs:tt,
            vis: $vis:vis,
            name: $name:ident,
            lt: $lt:tt,
            var: $var:ident,
            payload: $payload:tt,
            rem: $rem:tt,
            parsed: [ $( $parsed:tt )* ],
        },
    ) => {
        $crate::__cli_cmd_parse_variants! {
            enum_attrs: $eattrs,
            vis: $vis,
            name: $name,
            lt: $lt,
            rem: $rem,
            parsed: [
                $( $parsed )*
                {
                    kept: $vkept,
                    docs: $vdocs,
                    ident: $var,
                    payload: $payload,
                    cname: $cname,
                    about: $about,
                    version: $version,
                    aliases: $aliases,
                    hidden: $hidden,
                }
            ],
        }
    };
    (
        vattrs: [ [ doc = $d:literal ] $( $rest:tt )* ],
        vkept: [ $( $vkept:tt )* ],
        vdocs: [ $( $vdocs:literal )* ],
        cname: $cname:tt,
        about: $about:tt,
        version: $version:tt,
        aliases: $aliases:tt,
        hidden: $hidden:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_split_vattrs! {
            vattrs: [ $( $rest )* ],
            vkept: [ $( $vkept )* [ doc = $d ] ],
            vdocs: [ $( $vdocs )* $d ],
            cname: $cname,
            about: $about,
            version: $version,
            aliases: $aliases,
            hidden: $hidden,
            ctx: $ctx,
        }
    };
    (
        vattrs: [ [ command ( $($opts:tt)* ) ] $( $rest:tt )* ],
        vkept: $vkept:tt,
        vdocs: $vdocs:tt,
        cname: $cname:tt,
        about: $about:tt,
        version: $version:tt,
        aliases: $aliases:tt,
        hidden: $hidden:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_parse_copts! {
            opts: [ $($opts)* ],
            vattrs_rest: [ $( $rest )* ],
            vkept: $vkept,
            vdocs: $vdocs,
            cname: $cname,
            about: $about,
            version: $version,
            aliases: $aliases,
            hidden: $hidden,
            ctx: $ctx,
        }
    };
    (
        vattrs: [ [ $($other:tt)* ] $( $rest:tt )* ],
        vkept: [ $( $vkept:tt )* ],
        vdocs: $vdocs:tt,
        cname: $cname:tt,
        about: $about:tt,
        version: $version:tt,
        aliases: $aliases:tt,
        hidden: $hidden:tt,
        ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_split_vattrs! {
            vattrs: [ $( $rest )* ],
            vkept: [ $( $vkept )* [ $($other)* ] ],
            vdocs: $vdocs,
            cname: $cname,
            about: $about,
            version: $version,
            aliases: $aliases,
            hidden: $hidden,
            ctx: $ctx,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_cmd_parse_copts {
    (
        opts: [],
        vattrs_rest: $vattrs_rest:tt, vkept: $vkept:tt, vdocs: $vdocs:tt,
        cname: $cname:tt, about: $about:tt, version: $version:tt,
        aliases: $aliases:tt, hidden: $hidden:tt, ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_split_vattrs! {
            vattrs: $vattrs_rest, vkept: $vkept, vdocs: $vdocs,
            cname: $cname, about: $about, version: $version,
            aliases: $aliases, hidden: $hidden, ctx: $ctx,
        }
    };
    (
        opts: [ name = $n:literal $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt, vkept: $vkept:tt, vdocs: $vdocs:tt,
        cname: $old:tt, about: $about:tt, version: $version:tt,
        aliases: $aliases:tt, hidden: $hidden:tt, ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_parse_copts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest, vkept: $vkept, vdocs: $vdocs,
            cname: [ custom($n) ], about: $about, version: $version,
            aliases: $aliases, hidden: $hidden, ctx: $ctx,
        }
    };
    (
        opts: [ about = $a:literal $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt, vkept: $vkept:tt, vdocs: $vdocs:tt,
        cname: $cname:tt, about: $old:tt, version: $version:tt,
        aliases: $aliases:tt, hidden: $hidden:tt, ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_parse_copts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest, vkept: $vkept, vdocs: $vdocs,
            cname: $cname, about: [ custom($a) ], version: $version,
            aliases: $aliases, hidden: $hidden, ctx: $ctx,
        }
    };
    (
        opts: [ version = $v:literal $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt, vkept: $vkept:tt, vdocs: $vdocs:tt,
        cname: $cname:tt, about: $about:tt, version: $old:tt,
        aliases: $aliases:tt, hidden: $hidden:tt, ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_parse_copts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest, vkept: $vkept, vdocs: $vdocs,
            cname: $cname, about: $about, version: [ some($v) ],
            aliases: $aliases, hidden: $hidden, ctx: $ctx,
        }
    };
    (
        opts: [ alias = $al:literal $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt, vkept: $vkept:tt, vdocs: $vdocs:tt,
        cname: $cname:tt, about: $about:tt, version: $version:tt,
        aliases: [ $( $als:literal )* ], hidden: $hidden:tt, ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_parse_copts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest, vkept: $vkept, vdocs: $vdocs,
            cname: $cname, about: $about, version: $version,
            aliases: [ $( $als )* $al ], hidden: $hidden, ctx: $ctx,
        }
    };
    (
        opts: [ hidden $( , $($rest:tt)* )? ],
        vattrs_rest: $vattrs_rest:tt, vkept: $vkept:tt, vdocs: $vdocs:tt,
        cname: $cname:tt, about: $about:tt, version: $version:tt,
        aliases: $aliases:tt, hidden: $old:tt, ctx: $ctx:tt,
    ) => {
        $crate::__cli_cmd_parse_copts! {
            opts: [ $( $($rest)* )? ],
            vattrs_rest: $vattrs_rest, vkept: $vkept, vdocs: $vdocs,
            cname: $cname, about: $about, version: $version,
            aliases: $aliases, hidden: true, ctx: $ctx,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_doc_str {
    ([ custom($s:literal) ], $docs:tt) => {
        $s
    };
    ([ auto ], []) => {
        ""
    };
    ([ auto ], [ $( $d:literal )+ ]) => {{
        const __CLI_DOC_LINES: &[&str] = &[ $( $d ),+ ];
        const __CLI_DOC_BYTES: &[u8] = &$crate::__private::join_doc::<
            { $crate::__private::join_doc_len(__CLI_DOC_LINES) },
        >(__CLI_DOC_LINES);
        $crate::__private::str_from_utf8(__CLI_DOC_BYTES)
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_opt_str {
    ([ some($s:literal) ]) => {
        ::core::option::Option::Some($s)
    };
    ([ none ]) => {
        ::core::option::Option::None
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_cmd_variant_spec {
    ($lt:lifetime, $var:ident, [], $cname:tt, $about:tt, $docs:tt, $version:tt, [ $( $al:literal )* ], $hidden:tt) => {{
        const __CLI_SUB_NAME: &str = $crate::__cli_pascal_name!($cname, $var);
        const __CLI_SUB_ABOUT: &str = $crate::__cli_doc_str!($about, $docs);
        const __CLI_UNIT_SPEC: $crate::CommandSpec = $crate::CommandSpec {
            name: __CLI_SUB_NAME,
            about: __CLI_SUB_ABOUT,
            version: $crate::__cli_opt_str!($version),
            ..$crate::CommandSpec::EMPTY
        };
        $crate::SubcommandSpec {
            name: __CLI_SUB_NAME,
            aliases: &[ $( $al ),* ],
            about: __CLI_SUB_ABOUT,
            spec: &__CLI_UNIT_SPEC,
            hidden: $hidden,
        }
    }};
    ($lt:lifetime, $var:ident, [ ($vty:ty) ], $cname:tt, $about:tt, $docs:tt, $version:tt, [ $( $al:literal )* ], $hidden:tt) => {{
        const __CLI_SUB_NAME: &str = $crate::__cli_pascal_name!($cname, $var);
        const __CLI_VAR_ABOUT: &str = $crate::__cli_doc_str!($about, $docs);
        let __cli_child_spec: &'static $crate::CommandSpec = &<$vty as $crate::CliArgs<$lt>>::SPEC;
        let __cli_sub_about: &'static str = if !__CLI_VAR_ABOUT.is_empty() {
            __CLI_VAR_ABOUT
        } else {
            __cli_child_spec.about
        };
        $crate::SubcommandSpec {
            name: __CLI_SUB_NAME,
            aliases: &[ $( $al ),* ],
            about: __cli_sub_about,
            spec: __cli_child_spec,
            hidden: $hidden,
        }
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_cmd_variant_parse {
    ($lt:lifetime, $var:ident, [], $cname:tt, $about:tt, $docs:tt, $version:tt, [ $( $al:literal )* ], $name_bytes:ident, $program:ident, $path:ident, $iter:ident) => {{
        const __CLI_SUB_NAME: &str = $crate::__cli_pascal_name!($cname, $var);
        if $name_bytes == __CLI_SUB_NAME.as_bytes()
            $( || $name_bytes == $al.as_bytes() )*
        {
            const __CLI_SUB_ABOUT: &str = $crate::__cli_doc_str!($about, $docs);
            const __CLI_UNIT_SPEC: $crate::CommandSpec = $crate::CommandSpec {
                name: __CLI_SUB_NAME,
                about: __CLI_SUB_ABOUT,
                version: $crate::__cli_opt_str!($version),
                ..$crate::CommandSpec::EMPTY
            };
            $path.push(__CLI_SUB_NAME);
            return ::core::result::Result::Ok(
                $crate::parse_unit_subcommand(&__CLI_UNIT_SPEC, $program, *$path, $iter)?
                    .map(|()| Self::$var),
            );
        }
    }};
    ($lt:lifetime, $var:ident, [ ($vty:ty) ], $cname:tt, $about:tt, $docs:tt, $version:tt, [ $( $al:literal )* ], $name_bytes:ident, $program:ident, $path:ident, $iter:ident) => {{
        const __CLI_SUB_NAME: &str = $crate::__cli_pascal_name!($cname, $var);
        if $name_bytes == __CLI_SUB_NAME.as_bytes()
            $( || $name_bytes == $al.as_bytes() )*
        {
            $path.push(__CLI_SUB_NAME);
            return ::core::result::Result::Ok(
                $crate::parse_command_iter::<$vty, _>($program, $path, $iter)?.map(Self::$var),
            );
        }
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_cmd_emit {
    (
        enum_attrs: [ $( [ $($eattr:tt)* ] )* ],
        vis: $vis:vis,
        name: $name:ident,
        lt: [ $lt:lifetime ],
        variants: [
            $(
                {
                    kept: [ $( [ $($vkept:tt)* ] )* ],
                    docs: $vdocs:tt,
                    ident: $var:ident,
                    payload: [ $( ( $vty:ty ) )? ],
                    cname: $cname:tt,
                    about: $about:tt,
                    version: $version:tt,
                    aliases: $aliases:tt,
                    hidden: $hidden:tt,
                }
            )*
        ],
    ) => {
        $( #[ $($eattr)* ] )*
        $vis enum $name<$lt> {
            $(
                $( #[ $($vkept)* ] )*
                $var $( ( $vty ) )?,
            )*
        }

        impl<$lt> $crate::CliSubcommand<$lt> for $name<$lt> {
            const SPECS: &'static [$crate::SubcommandSpec] = &[
                $(
                    $crate::__cli_cmd_variant_spec!(
                        $lt, $var, [ $( ($vty) )? ], $cname, $about, $vdocs, $version, $aliases, $hidden
                    ),
                )*
            ];

            const REQUIRED: bool = true;

            #[allow(unused_variables)]
            fn parse_subcommand<__CliIter>(
                __cli_name: &$lt [u8],
                __cli_program: ::core::option::Option<&$lt [u8]>,
                __cli_path: &mut $crate::HelpPath,
                __cli_iter: &mut __CliIter,
            ) -> ::core::result::Result<$crate::ParseOutcome<$lt, Self>, $crate::CliError<$lt>>
            where
                __CliIter: ::core::iter::Iterator<Item = &$lt [u8]>,
            {
                $(
                    $crate::__cli_cmd_variant_parse!(
                        $lt, $var, [ $( ($vty) )? ], $cname, $about, $vdocs, $version, $aliases,
                        __cli_name, __cli_program, __cli_path, __cli_iter
                    );
                )*
                ::core::result::Result::Err($crate::CliError::UnknownSubcommand(__cli_name))
            }

            #[inline]
            fn missing() -> ::core::result::Result<Self, $crate::CliError<$lt>> {
                ::core::result::Result::Err($crate::CliError::MissingSubcommand)
            }
        }
    };
    (
        enum_attrs: [ $( [ $($eattr:tt)* ] )* ],
        vis: $vis:vis,
        name: $name:ident,
        lt: [],
        variants: [
            $(
                {
                    kept: [ $( [ $($vkept:tt)* ] )* ],
                    docs: $vdocs:tt,
                    ident: $var:ident,
                    payload: [ $( ( $vty:ty ) )? ],
                    cname: $cname:tt,
                    about: $about:tt,
                    version: $version:tt,
                    aliases: $aliases:tt,
                    hidden: $hidden:tt,
                }
            )*
        ],
    ) => {
        $( #[ $($eattr)* ] )*
        $vis enum $name {
            $(
                $( #[ $($vkept)* ] )*
                $var $( ( $vty ) )?,
            )*
        }

        impl<'__cli> $crate::CliSubcommand<'__cli> for $name {
            const SPECS: &'static [$crate::SubcommandSpec] = &[
                $(
                    $crate::__cli_cmd_variant_spec!(
                        '__cli, $var, [ $( ($vty) )? ], $cname, $about, $vdocs, $version, $aliases, $hidden
                    ),
                )*
            ];

            const REQUIRED: bool = true;

            #[allow(unused_variables)]
            fn parse_subcommand<__CliIter>(
                __cli_name: &'__cli [u8],
                __cli_program: ::core::option::Option<&'__cli [u8]>,
                __cli_path: &mut $crate::HelpPath,
                __cli_iter: &mut __CliIter,
            ) -> ::core::result::Result<$crate::ParseOutcome<'__cli, Self>, $crate::CliError<'__cli>>
            where
                __CliIter: ::core::iter::Iterator<Item = &'__cli [u8]>,
            {
                $(
                    $crate::__cli_cmd_variant_parse!(
                        '__cli, $var, [ $( ($vty) )? ], $cname, $about, $vdocs, $version, $aliases,
                        __cli_name, __cli_program, __cli_path, __cli_iter
                    );
                )*
                ::core::result::Result::Err($crate::CliError::UnknownSubcommand(__cli_name))
            }

            #[inline]
            fn missing() -> ::core::result::Result<Self, $crate::CliError<'__cli>> {
                ::core::result::Result::Err($crate::CliError::MissingSubcommand)
            }
        }
    };
}

// ============================================================================
// `cli_args!` — Static-Memory Struct CLI Parser (`CliArgs`)
// ============================================================================

/// Declares a struct that implements [`crate::CliArgs`] with static `.rodata` schemas and zero
/// heap allocation.
///
/// Struct attributes:
/// - `/// doc comments` become the command's `--help` summary.
/// - `#[command(name = "...", version = "...", about = "...")]` configures command metadata.
/// - Standard attributes such as `#[derive(...)]` and `#[allow(...)]` pass through verbatim.
///
/// Field annotations (`#[arg(...)]`, modifiers may appear in any order):
/// - Default (no kind keyword): named value option (`--field-name <VAL>`, required unless `default` is set)
/// - `flag`: boolean switch (`bool`, default `false`)
/// - `count`: repeatable switch counter (`u8`/`u16`/`u32`/`u64`/`usize`, saturating increment)
/// - `opt`: optional field (`Option<T>`) — works on both named options and `pos`
/// - `repeat`: repeatable field (`InlineVec<T, N>`) — works on both named options and `pos`
/// - `pos`: positional argument (combine with `opt`, `default = ...`, or `repeat`)
/// - `flatten`: merges another `cli_args!` struct's flags into this command
/// - `subcommand`: dispatches a [`cli_commands!`] enum (`Cmd` for required, `Option<Cmd>` for optional)
///
/// Option modifiers:
/// - `short = 'p'` (ASCII char literal)
/// - `long = "custom-name"` (`long = ""` for short-only)
/// - `value_name = "PORT"` (placeholder in `--help`)
/// - `default = <expr>` (default expression)
/// - `default_display = "..."` (overrides `[default: ...]` in `--help`; `""` hides it)
/// - `parser = <fn>` (custom `fn(&[u8]) -> Option<T>`)
/// - `expected = "..."` (expected format label for `InvalidValue` with custom `parser`)
/// - `help = "..."` (overrides `///` doc comment)
/// - `hidden` (omits from `--help`)
#[macro_export]
macro_rules! cli_args {
    (
        $( #[ $($sattr:tt)* ] )*
        $vis:vis struct $name:ident < $lt:lifetime > {
            $(
                $( #[ $($fattr:tt)* ] )*
                $fvis:vis $fident:ident : $fty:ty
            ),* $(,)?
        }
    ) => {
        $crate::__cli_args_split_sattrs! {
            sattrs: [ $( [ $($sattr)* ] )* ],
            s_kept: [],
            s_docs: [],
            s_name: [ auto ],
            s_about: [ auto ],
            s_version: [ none ],
            vis: $vis,
            name: $name,
            lt: [ $lt ],
            fields: [
                $(
                    {
                        attrs: [ $( [ $($fattr)* ] )* ],
                        vis: $fvis,
                        ident: $fident,
                        ty: $fty,
                    }
                )*
            ],
        }
    };
    (
        $( #[ $($sattr:tt)* ] )*
        $vis:vis struct $name:ident {
            $(
                $( #[ $($fattr:tt)* ] )*
                $fvis:vis $fident:ident : $fty:ty
            ),* $(,)?
        }
    ) => {
        $crate::__cli_args_split_sattrs! {
            sattrs: [ $( [ $($sattr)* ] )* ],
            s_kept: [],
            s_docs: [],
            s_name: [ auto ],
            s_about: [ auto ],
            s_version: [ none ],
            vis: $vis,
            name: $name,
            lt: [],
            fields: [
                $(
                    {
                        attrs: [ $( [ $($fattr)* ] )* ],
                        vis: $fvis,
                        ident: $fident,
                        ty: $fty,
                    }
                )*
            ],
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_args_split_sattrs {
    (
        sattrs: [],
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_emit_all! {
            s_kept: $s_kept, s_docs: $s_docs,
            s_name: $s_name, s_about: $s_about, s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
    (
        sattrs: [ [ doc = $d:literal ] $( $rest:tt )* ],
        s_kept: [ $( $s_kept:tt )* ], s_docs: [ $( $s_docs:literal )* ],
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_split_sattrs! {
            sattrs: [ $( $rest )* ],
            s_kept: [ $( $s_kept )* [ doc = $d ] ], s_docs: [ $( $s_docs )* $d ],
            s_name: $s_name, s_about: $s_about, s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
    (
        sattrs: [ [ command ( $($opts:tt)* ) ] $( $rest:tt )* ],
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_parse_sopts! {
            opts: [ $($opts)* ], sattrs_rest: [ $( $rest )* ],
            s_kept: $s_kept, s_docs: $s_docs,
            s_name: $s_name, s_about: $s_about, s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
    (
        sattrs: [ [ $($other:tt)* ] $( $rest:tt )* ],
        s_kept: [ $( $s_kept:tt )* ], s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_split_sattrs! {
            sattrs: [ $( $rest )* ],
            s_kept: [ $( $s_kept )* [ $($other)* ] ], s_docs: $s_docs,
            s_name: $s_name, s_about: $s_about, s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_args_parse_sopts {
    (
        opts: [], sattrs_rest: $sattrs_rest:tt,
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_split_sattrs! {
            sattrs: $sattrs_rest,
            s_kept: $s_kept, s_docs: $s_docs,
            s_name: $s_name, s_about: $s_about, s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
    (
        opts: [ name = $n:literal $( , $($rest:tt)* )? ], sattrs_rest: $sattrs_rest:tt,
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $old:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_parse_sopts! {
            opts: [ $( $($rest)* )? ], sattrs_rest: $sattrs_rest,
            s_kept: $s_kept, s_docs: $s_docs,
            s_name: [ custom($n) ], s_about: $s_about, s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
    (
        opts: [ about = $a:literal $( , $($rest:tt)* )? ], sattrs_rest: $sattrs_rest:tt,
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $old:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_parse_sopts! {
            opts: [ $( $($rest)* )? ], sattrs_rest: $sattrs_rest,
            s_kept: $s_kept, s_docs: $s_docs,
            s_name: $s_name, s_about: [ custom($a) ], s_version: $s_version,
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
    (
        opts: [ version = $v:literal $( , $($rest:tt)* )? ], sattrs_rest: $sattrs_rest:tt,
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $old:tt,
        vis: $vis:vis, name: $name:ident, lt: $lt:tt, fields: $fields:tt,
    ) => {
        $crate::__cli_args_parse_sopts! {
            opts: [ $( $($rest)* )? ], sattrs_rest: $sattrs_rest,
            s_kept: $s_kept, s_docs: $s_docs,
            s_name: $s_name, s_about: $s_about, s_version: [ some($v) ],
            vis: $vis, name: $name, lt: $lt, fields: $fields,
        }
    };
}

// ============================================================================
// Struct Definition Emitter (strips `#[arg(...)]` cleanly, 1 step per field)
// ============================================================================

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_emit_struct {
    (
        s_kept: [ $( [ $($sattr:tt)* ] )* ],
        vis: $vis:vis,
        name: $name:ident,
        lt: [ $lt:lifetime ],
        rem: [],
        out: [ $( { attrs: [ $( [ $($kattr:tt)* ] )* ], vis: $fvis:vis, ident: $fident:ident, ty: $fty:ty } )* ],
    ) => {
        $( #[ $($sattr)* ] )*
        $vis struct $name<$lt> {
            $(
                $( #[ $($kattr)* ] )*
                $fvis $fident: $fty,
            )*
        }
    };
    (
        s_kept: [ $( [ $($sattr:tt)* ] )* ],
        vis: $vis:vis,
        name: $name:ident,
        lt: [],
        rem: [],
        out: [ $( { attrs: [ $( [ $($kattr:tt)* ] )* ], vis: $fvis:vis, ident: $fident:ident, ty: $fty:ty } )* ],
    ) => {
        $( #[ $($sattr)* ] )*
        $vis struct $name {
            $(
                $( #[ $($kattr)* ] )*
                $fvis $fident: $fty,
            )*
        }
    };
    // Fast path: 0+ doc comments + 0+ `#[arg(...)]` attrs in one step per field.
    (
        s_kept: $s_kept:tt, vis: $vis:vis, name: $name:ident, lt: $lt:tt,
        rem: [
            {
                attrs: [ $( [ doc = $d:literal ] )* $( [ arg ( $($a:tt)* ) ] )* ],
                vis: $fvis:vis, ident: $fident:ident, ty: $fty:ty $(,)?
            }
            $( $rest:tt )*
        ],
        out: [ $( $out:tt )* ],
    ) => {
        $crate::__cli_emit_struct! {
            s_kept: $s_kept, vis: $vis, name: $name, lt: $lt,
            rem: [ $( $rest )* ],
            out: [ $( $out )* { attrs: [ $( [ doc = $d ] )* ], vis: $fvis, ident: $fident, ty: $fty } ],
        }
    };
    // General fallback: arbitrary ordering of `#[arg(...)]` and other attributes on a field.
    (
        s_kept: $s_kept:tt, vis: $vis:vis, name: $name:ident, lt: $lt:tt,
        rem: [
            { attrs: $fattrs:tt, vis: $fvis:vis, ident: $fident:ident, ty: $fty:ty $(,)? }
            $( $rest:tt )*
        ],
        out: $out:tt,
    ) => {
        $crate::__cli_strip_one_field! {
            fattrs: $fattrs,
            kept: [],
            s_kept: $s_kept, vis: $vis, name: $name, lt: $lt,
            fvis: $fvis, fident: $fident, fty: $fty,
            rem: [ $( $rest )* ],
            out: $out,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_strip_one_field {
    (
        fattrs: [], kept: $kept:tt,
        s_kept: $s_kept:tt, vis: $vis:vis, name: $name:ident, lt: $lt:tt,
        fvis: $fvis:vis, fident: $fident:ident, fty: $fty:ty,
        rem: $rem:tt, out: [ $( $out:tt )* ],
    ) => {
        $crate::__cli_emit_struct! {
            s_kept: $s_kept, vis: $vis, name: $name, lt: $lt,
            rem: $rem,
            out: [ $( $out )* { attrs: $kept, vis: $fvis, ident: $fident, ty: $fty } ],
        }
    };
    (
        fattrs: [ [ arg ( $($a:tt)* ) ] $( $rest:tt )* ], kept: $kept:tt,
        s_kept: $s_kept:tt, vis: $vis:vis, name: $name:ident, lt: $lt:tt,
        fvis: $fvis:vis, fident: $fident:ident, fty: $fty:ty,
        rem: $rem:tt, out: $out:tt,
    ) => {
        $crate::__cli_strip_one_field! {
            fattrs: [ $( $rest )* ], kept: $kept,
            s_kept: $s_kept, vis: $vis, name: $name, lt: $lt,
            fvis: $fvis, fident: $fident, fty: $fty,
            rem: $rem, out: $out,
        }
    };
    (
        fattrs: [ [ $($other:tt)* ] $( $rest:tt )* ], kept: [ $( $kept:tt )* ],
        s_kept: $s_kept:tt, vis: $vis:vis, name: $name:ident, lt: $lt:tt,
        fvis: $fvis:vis, fident: $fident:ident, fty: $fty:ty,
        rem: $rem:tt, out: $out:tt,
    ) => {
        $crate::__cli_strip_one_field! {
            fattrs: [ $( $rest )* ], kept: [ $( $kept )* [ $($other)* ] ],
            s_kept: $s_kept, vis: $vis, name: $name, lt: $lt,
            fvis: $fvis, fident: $fident, fty: $fty,
            rem: $rem, out: $out,
        }
    };
}

// ============================================================================
// Per-Field Parallel Attribute Parser (O(1) recursion depth across all fields)
// ============================================================================

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_eval {
    (
        action: $action:ident,
        lt: $lt:lifetime,
        attrs: $attrs:tt,
        ident: $fident:ident,
        ty: $fty:ty,
        extra: $extra:tt $(,)?
    ) => {
        $crate::__cli_field_split_attrs! {
            attrs: $attrs,
            docs: [],
            is_pos: false,
            mode: value,
            short: [ none ],
            long: [ auto ],
            value_name: [ auto ],
            default: [ none ],
            default_display: [ auto ],
            parser: [ auto ],
            expected: [ auto ],
            help: [ auto ],
            hidden: false,
            action: $action,
            lt: $lt,
            ident: $fident,
            ty: $fty,
            extra: $extra,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_split_attrs {
    (
        attrs: [],
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_action! {
            @$action
            lt: $lt, ident: $fident, ty: $fty,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            extra: $extra,
        }
    };
    (
        attrs: [ [ doc = $d:literal ] $( $rest:tt )* ],
        docs: [ $( $docs:literal )* ], is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_split_attrs! {
            attrs: [ $( $rest )* ],
            docs: [ $( $docs )* $d ], is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        attrs: [ [ arg ( $($opts:tt)* ) ] $( $rest:tt )* ],
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $($opts)* ],
            attrs_rest: [ $( $rest )* ],
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        attrs: [ [ $($other:tt)* ] $( $rest:tt )* ],
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_split_attrs! {
            attrs: [ $( $rest )* ],
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_parse_opts {
    (
        opts: [], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_split_attrs! {
            attrs: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ pos $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $old:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: true, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ flag $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $old:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: flag,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ count $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $old:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: count,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ opt $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $old:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: opt,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ repeat $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $old:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: repeat,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ flatten $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $old:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: false, mode: flatten,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ subcommand $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $old:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: false, mode: subcommand,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ short = $ch:literal $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $old:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: [ some($ch) ], long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ long = $l:literal $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $old:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: [ custom($l) ], value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ value_name = $v:literal $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $old:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: [ custom($v) ],
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ default = $d:expr $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $old:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: [ some($d) ], default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ default_display = $d:literal $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $old:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: [ custom($d) ],
            parser: $parser, expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ parser = $f:expr $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $old:tt, expected: $exp:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: [ custom($f) ], expected: $exp, help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ expected = $ex:literal $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $old:tt, help: $help:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: [ custom($ex) ], help: $help, hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ help = $hlp:literal $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $old:tt, hidden: $hid:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: [ custom($hlp) ], hidden: $hid,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
    (
        opts: [ hidden $( , $($more:tt)* )? ], attrs_rest: $rest:tt,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $parser:tt, expected: $exp:tt, help: $help:tt, hidden: $old:tt,
        action: $action:ident, lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty, extra: $extra:tt,
    ) => {
        $crate::__cli_field_parse_opts! {
            opts: [ $( $($more)* )? ], attrs_rest: $rest,
            docs: $docs, is_pos: $is_pos, mode: $mode,
            short: $short, long: $long, value_name: $vn,
            default: $def, default_display: $dd,
            parser: $parser, expected: $exp, help: $help, hidden: true,
            action: $action, lt: $lt, ident: $fident, ty: $fty, extra: $extra,
        }
    };
}

// ============================================================================
// Per-Field Actions
// ============================================================================

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_action {
    // 1. Optional ArgSpec entry for compile-time compaction
    (
        @opt_arg_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::None
    };
    (
        @opt_arg_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::None
    };
    (
        @opt_arg_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: subcommand,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::None
    };
    (
        @opt_arg_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::Some($crate::ArgSpec {
            short: $crate::__cli_field_short!($short),
            long: $crate::__cli_field_long!($long, $fident),
            arity: $crate::__cli_arg_arity!($mode),
            value_name: $crate::__cli_arg_vname!($vn, $mode, $fty, $lt),
            help: $crate::__cli_doc_str!($h, $docs),
            required: $crate::__cli_is_required!($mode, $def),
            repeatable: $crate::__cli_is_repeatable!($mode),
            default_display: $crate::__cli_default_display!($dd, $def),
            hidden: $hid,
        })
    };

    // 1b. Compile-time counts (pure usize literals, no type/lifetime references)
    (
        @count_arg
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        0usize
    };
    (
        @count_arg
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: subcommand,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        0usize
    };
    (
        @count_arg
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        0usize
    };
    (
        @count_arg
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        1usize
    };

    (
        @count_pos
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        1usize
    };
    (
        @count_pos
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        0usize
    };

    (
        @count_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        1usize
    };
    (
        @count_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        0usize
    };

    // 2. Optional PositionalSpec entry
    (
        @opt_pos_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::Some($crate::PositionalSpec {
            name: $crate::__cli_pos_name!($vn, $fident),
            help: $crate::__cli_doc_str!($h, $docs),
            required: $crate::__cli_is_required!($mode, $def),
            repeatable: $crate::__cli_is_repeatable!($mode),
            default_display: $crate::__cli_default_display!($dd, $def),
            hidden: $hid,
        })
    };
    (
        @opt_pos_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::None
    };

    // 3. Optional flattened CommandSpec entry
    (
        @opt_flat_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::Some(&<$fty as $crate::CliArgs<$lt>>::SPEC)
    };
    (
        @opt_flat_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::None
    };

    // 4. Optional subcommand (specs, required) pair
    (
        @opt_sub_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: subcommand,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::Some((
            <$fty as $crate::CliSubcommand<$lt>>::SPECS,
            <$fty as $crate::CliSubcommand<$lt>>::REQUIRED,
        ))
    };
    (
        @opt_sub_spec
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        ::core::option::Option::None
    };

    // 5. Slot type for State
    (
        @slot_ty
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        $crate::__cli_slot_ty!($lt, $mode, $fty)
    };

    // 6. apply_long statement (own flags pass)
    (
        @apply_long_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};
    (
        @apply_long_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};
    (
        @apply_long_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: subcommand,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};
    (
        @apply_long_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($name_var:ident, $val_var:ident),
    ) => {{
        const __CLI_LONG: &str = $crate::__cli_field_long!($long, $fident);
        if !__CLI_LONG.is_empty() && $name_var == __CLI_LONG.as_bytes() {
            const __CLI_LABEL: &str = $crate::__cli_field_label!($long, $short, $fident);
            $crate::__cli_apply_named_val!(
                $lt,
                $mode,
                $fident,
                $fty,
                $p,
                $e,
                $val_var,
                __CLI_LABEL
            );
            return ::core::result::Result::Ok(true);
        }
    }};

    // 7. apply_long statement (flattened children pass)
    (
        @apply_long_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($name_var:ident, $val_var:ident),
    ) => {
        if <$fty as $crate::CliArgs<$lt>>::apply_long($fident, $name_var, $val_var)? {
            return ::core::result::Result::Ok(true);
        }
    };
    (
        @apply_long_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};

    // 8. apply_short statement (own flags pass)
    (
        @apply_short_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};
    (
        @apply_short_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};
    (
        @apply_short_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: subcommand,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};
    (
        @apply_short_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($ch_var:ident, $val_var:ident),
    ) => {
        if $crate::__cli_field_short!($short) == ::core::option::Option::Some($ch_var) {
            const __CLI_LABEL: &str = $crate::__cli_field_label!($long, $short, $fident);
            $crate::__cli_apply_named_val!(
                $lt,
                $mode,
                $fident,
                $fty,
                $p,
                $e,
                $val_var,
                __CLI_LABEL
            );
            return ::core::result::Result::Ok(true);
        }
    };

    // 9. apply_short statement (flattened children pass)
    (
        @apply_short_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($ch_var:ident, $val_var:ident),
    ) => {
        if <$fty as $crate::CliArgs<$lt>>::apply_short($fident, $ch_var, $val_var)? {
            return ::core::result::Result::Ok(true);
        }
    };
    (
        @apply_short_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};

    // 10. apply_positional (own positionals pass)
    (
        @apply_pos_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: true, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($arg_var:ident, $pos_idx:ident, $slot:ident),
    ) => {{
        const __CLI_PNAME: &str = $crate::__cli_pos_name!($vn, $fident);
        $crate::__cli_apply_pos_val!(
            $lt,
            $mode,
            $fident,
            $fty,
            $p,
            $e,
            $arg_var,
            __CLI_PNAME,
            $pos_idx,
            $slot
        );
    }};
    (
        @apply_pos_own
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};

    // 11. apply_positional (flattened children pass)
    (
        @apply_pos_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: flatten,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($arg_var:ident),
    ) => {
        if <$fty as $crate::CliArgs<$lt>>::apply_positional($fident, $arg_var)? {
            return ::core::result::Result::Ok(true);
        }
    };
    (
        @apply_pos_flat
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};

    // 12. apply_subcommand
    (
        @apply_sub
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: false, mode: subcommand,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt,
        extra: ($name_var:ident, $prog_var:ident, $path_var:ident, $iter_var:ident),
    ) => {
        return match <$fty as $crate::CliSubcommand<$lt>>::parse_subcommand(
            $name_var, $prog_var, $path_var, $iter_var,
        )? {
            $crate::ParseOutcome::Parsed(__cli_val) => {
                *$fident = ::core::option::Option::Some(__cli_val);
                ::core::result::Result::Ok($crate::SubcommandOutcome::Matched)
            }
            $crate::ParseOutcome::Help(__cli_req) => {
                ::core::result::Result::Ok($crate::SubcommandOutcome::Help(__cli_req))
            }
            $crate::ParseOutcome::Version(__cli_ver) => {
                ::core::result::Result::Ok($crate::SubcommandOutcome::Version(__cli_ver))
            }
        };
    };
    (
        @apply_sub
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {};

    // 13. finish field expression
    (
        @finish
        lt: $lt:lifetime, ident: $fident:ident, ty: $fty:ty,
        docs: $docs:tt, is_pos: $is_pos:tt, mode: $mode:ident,
        short: $short:tt, long: $long:tt, value_name: $vn:tt,
        default: $def:tt, default_display: $dd:tt,
        parser: $p:tt, expected: $e:tt, help: $h:tt, hidden: $hid:tt, extra: $extra:tt,
    ) => {
        $crate::__cli_finish_field!($lt, $is_pos, $mode, $fident, $fty, $long, $short, $vn, $def)
    };
}

// ============================================================================
// Low-Level Field Codegen Helpers
// ============================================================================

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_long {
    ([ custom($l:literal) ], $ident:ident) => {
        $l
    };
    ([ auto ], $ident:ident) => {{
        const __CLI_BYTES: &[u8] = &$crate::__private::ident_to_kebab::<
            { $crate::__private::ident_kebab_len(::core::stringify!($ident)) },
        >(::core::stringify!($ident));
        $crate::__private::str_from_utf8(__CLI_BYTES)
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_short {
    ([ some($ch:literal) ]) => {
        ::core::option::Option::Some($crate::__private::ascii_short($ch))
    };
    ([ none ]) => {
        ::core::option::Option::None
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_field_label {
    ($long:tt, $short:tt, $ident:ident) => {{
        const __CLI_LONG: &str = $crate::__cli_field_long!($long, $ident);
        const __CLI_SHORT: ::core::option::Option<u8> = $crate::__cli_field_short!($short);
        const __CLI_LABEL_BYTES: &[u8] = &$crate::__private::flag_label::<
            { $crate::__private::flag_label_len(__CLI_LONG, __CLI_SHORT) },
        >(__CLI_LONG, __CLI_SHORT);
        $crate::__private::str_from_utf8(__CLI_LABEL_BYTES)
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_pos_name {
    ([ custom($v:literal) ], $ident:ident) => {
        $v
    };
    ([ auto ], $ident:ident) => {{
        const __CLI_BYTES: &[u8] = &$crate::__private::ident_to_upper::<
            { $crate::__private::ident_upper_len(::core::stringify!($ident)) },
        >(::core::stringify!($ident));
        $crate::__private::str_from_utf8(__CLI_BYTES)
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_arg_vname {
    ([ custom($v:literal) ], $mode:ident, $fty:ty, $lt:lifetime) => {
        $v
    };
    ([ auto ], flag, $fty:ty, $lt:lifetime) => {
        ""
    };
    ([ auto ], count, $fty:ty, $lt:lifetime) => {
        ""
    };
    ([ auto ], value, $fty:ty, $lt:lifetime) => {
        <$fty as $crate::FromCliValue<$lt>>::VALUE_NAME
    };
    ([ auto ], opt, $fty:ty, $lt:lifetime) => {
        <<$fty as $crate::OptionalSlot>::Item as $crate::FromCliValue<$lt>>::VALUE_NAME
    };
    ([ auto ], repeat, $fty:ty, $lt:lifetime) => {
        <<$fty as $crate::RepeatSlot>::Item as $crate::FromCliValue<$lt>>::VALUE_NAME
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_arg_arity {
    (flag) => {
        $crate::ValueArity::None
    };
    (count) => {
        $crate::ValueArity::None
    };
    (value) => {
        $crate::ValueArity::Required
    };
    (opt) => {
        $crate::ValueArity::Required
    };
    (repeat) => {
        $crate::ValueArity::Required
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_is_required {
    (value, [ none ]) => {
        true
    };
    ($mode:ident, $def:tt) => {
        false
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_is_repeatable {
    (repeat) => {
        true
    };
    ($mode:ident) => {
        false
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_default_display {
    ([ custom($d:literal) ], $def:tt) => {
        if $d.is_empty() {
            ::core::option::Option::None
        } else {
            ::core::option::Option::Some($d)
        }
    };
    ([ auto ], [ some($e:expr) ]) => {
        ::core::option::Option::Some(::core::stringify!($e))
    };
    ([ auto ], [ none ]) => {
        ::core::option::Option::None
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_slot_ty {
    ($lt:lifetime, flag, $fty:ty) => {
        bool
    };
    ($lt:lifetime, count, $fty:ty) => {
        $fty
    };
    ($lt:lifetime, value, $fty:ty) => {
        ::core::option::Option<$fty>
    };
    ($lt:lifetime, opt, $fty:ty) => {
        $fty
    };
    ($lt:lifetime, repeat, $fty:ty) => {
        $fty
    };
    ($lt:lifetime, flatten, $fty:ty) => {
        <$fty as $crate::CliArgs<$lt>>::State
    };
    ($lt:lifetime, subcommand, $fty:ty) => {
        ::core::option::Option<$fty>
    };
}

// 4-at-a-time Cons chain builders keep recursion depth at N/4 even for huge CLI structs.
#[doc(hidden)]
#[macro_export]
macro_rules! __cli_state_ty {
    ($lt:lifetime, []) => {
        ()
    };
    (
        $lt:lifetime,
        [
            { attrs: $a1:tt, vis: $v1:vis, ident: $i1:ident, ty: $t1:ty $(,)? }
            { attrs: $a2:tt, vis: $v2:vis, ident: $i2:ident, ty: $t2:ty $(,)? }
            { attrs: $a3:tt, vis: $v3:vis, ident: $i3:ident, ty: $t3:ty $(,)? }
            { attrs: $a4:tt, vis: $v4:vis, ident: $i4:ident, ty: $t4:ty $(,)? }
            $( $tail:tt )*
        ]
    ) => {
        $crate::__private::Cons<
            $crate::__cli_field_eval! { action: slot_ty, lt: $lt, attrs: $a1, ident: $i1, ty: $t1, extra: () },
            $crate::__private::Cons<
                $crate::__cli_field_eval! { action: slot_ty, lt: $lt, attrs: $a2, ident: $i2, ty: $t2, extra: () },
                $crate::__private::Cons<
                    $crate::__cli_field_eval! { action: slot_ty, lt: $lt, attrs: $a3, ident: $i3, ty: $t3, extra: () },
                    $crate::__private::Cons<
                        $crate::__cli_field_eval! { action: slot_ty, lt: $lt, attrs: $a4, ident: $i4, ty: $t4, extra: () },
                        $crate::__cli_state_ty!($lt, [ $( $tail )* ]),
                    >,
                >,
            >,
        >
    };
    (
        $lt:lifetime,
        [
            { attrs: $a1:tt, vis: $v1:vis, ident: $i1:ident, ty: $t1:ty $(,)? }
            $( $tail:tt )*
        ]
    ) => {
        $crate::__private::Cons<
            $crate::__cli_field_eval! { action: slot_ty, lt: $lt, attrs: $a1, ident: $i1, ty: $t1, extra: () },
            $crate::__cli_state_ty!($lt, [ $( $tail )* ]),
        >
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_state_pat_mut {
    ([]) => {
        _
    };
    ([ $i1:ident $i2:ident $i3:ident $i4:ident $( $tail:ident )* ]) => {
        $crate::__private::Cons(
            ref mut $i1,
            $crate::__private::Cons(
                ref mut $i2,
                $crate::__private::Cons(
                    ref mut $i3,
                    $crate::__private::Cons(
                        ref mut $i4,
                        $crate::__cli_state_pat_mut!([ $( $tail )* ]),
                    ),
                ),
            ),
        )
    };
    ([ $i1:ident $( $tail:ident )* ]) => {
        $crate::__private::Cons(ref mut $i1, $crate::__cli_state_pat_mut!([ $( $tail )* ]))
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_state_pat_owned {
    ([]) => {
        ()
    };
    ([ $i1:ident $i2:ident $i3:ident $i4:ident $( $tail:ident )* ]) => {
        $crate::__private::Cons(
            $i1,
            $crate::__private::Cons(
                $i2,
                $crate::__private::Cons(
                    $i3,
                    $crate::__private::Cons(
                        $i4,
                        $crate::__cli_state_pat_owned!([ $( $tail )* ]),
                    ),
                ),
            ),
        )
    };
    ([ $i1:ident $( $tail:ident )* ]) => {
        $crate::__private::Cons($i1, $crate::__cli_state_pat_owned!([ $( $tail )* ]))
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_parse_item {
    ($lt:lifetime, $item_ty:ty, [ auto ], [ auto ], $raw:expr, $label:expr) => {
        <$item_ty as $crate::FromCliValue<$lt>>::from_cli_value($raw).ok_or(
            $crate::CliError::InvalidValue {
                flag: $label,
                value: $raw,
                expected: <$item_ty as $crate::FromCliValue<$lt>>::EXPECTED,
            },
        )?
    };
    ($lt:lifetime, $item_ty:ty, [ auto ], [ custom($exp:literal) ], $raw:expr, $label:expr) => {
        <$item_ty as $crate::FromCliValue<$lt>>::from_cli_value($raw).ok_or(
            $crate::CliError::InvalidValue {
                flag: $label,
                value: $raw,
                expected: $exp,
            },
        )?
    };
    ($lt:lifetime, $item_ty:ty, [ custom($pfn:expr) ], [ custom($exp:literal) ], $raw:expr, $label:expr) => {
        ($pfn)($raw).ok_or($crate::CliError::InvalidValue {
            flag: $label,
            value: $raw,
            expected: $exp,
        })?
    };
    ($lt:lifetime, $item_ty:ty, [ custom($pfn:expr) ], [ auto ], $raw:expr, $label:expr) => {
        ($pfn)($raw).ok_or($crate::CliError::InvalidValue {
            flag: $label,
            value: $raw,
            expected: "valid value",
        })?
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_apply_named_val {
    ($lt:lifetime, flag, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $val:ident, $label:expr) => {{
        let _ = $val;
        *$fident = true;
    }};
    ($lt:lifetime, count, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $val:ident, $label:expr) => {{
        let _ = $val;
        $crate::CounterSlot::bump($fident);
    }};
    ($lt:lifetime, value, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $val:ident, $label:expr) => {{
        let __cli_raw = $val.unwrap_or(b"");
        let __cli_parsed: $fty =
            $crate::__cli_parse_item!($lt, $fty, $parser, $expected, __cli_raw, $label);
        *$fident = ::core::option::Option::Some(__cli_parsed);
    }};
    ($lt:lifetime, opt, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $val:ident, $label:expr) => {{
        let __cli_raw = $val.unwrap_or(b"");
        let __cli_parsed = $crate::__cli_parse_item!(
            $lt,
            <$fty as $crate::OptionalSlot>::Item,
            $parser,
            $expected,
            __cli_raw,
            $label
        );
        $crate::OptionalSlot::set($fident, __cli_parsed);
    }};
    ($lt:lifetime, repeat, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $val:ident, $label:expr) => {{
        let __cli_raw = $val.unwrap_or(b"");
        let __cli_parsed = $crate::__cli_parse_item!(
            $lt,
            <$fty as $crate::RepeatSlot>::Item,
            $parser,
            $expected,
            __cli_raw,
            $label
        );
        if !$crate::RepeatSlot::push_item($fident, __cli_parsed) {
            return ::core::result::Result::Err($crate::CliError::TooManyValues {
                name: $label,
                max: <$fty as $crate::RepeatSlot>::CAPACITY,
            });
        }
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_apply_pos_val {
    ($lt:lifetime, value, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $raw:ident, $pos_name:expr, $pos_idx:ident, $slot:ident) => {{
        if *$pos_idx == $slot {
            *$pos_idx = (*$pos_idx).saturating_add(1);
            let __cli_parsed: $fty =
                $crate::__cli_parse_item!($lt, $fty, $parser, $expected, $raw, $pos_name);
            *$fident = ::core::option::Option::Some(__cli_parsed);
            return ::core::result::Result::Ok(true);
        }
        $slot = $slot.saturating_add(1);
    }};
    ($lt:lifetime, opt, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $raw:ident, $pos_name:expr, $pos_idx:ident, $slot:ident) => {{
        if *$pos_idx == $slot {
            *$pos_idx = (*$pos_idx).saturating_add(1);
            let __cli_parsed = $crate::__cli_parse_item!(
                $lt,
                <$fty as $crate::OptionalSlot>::Item,
                $parser,
                $expected,
                $raw,
                $pos_name
            );
            $crate::OptionalSlot::set($fident, __cli_parsed);
            return ::core::result::Result::Ok(true);
        }
        $slot = $slot.saturating_add(1);
    }};
    ($lt:lifetime, repeat, $fident:ident, $fty:ty, $parser:tt, $expected:tt, $raw:ident, $pos_name:expr, $pos_idx:ident, $slot:ident) => {{
        if *$pos_idx == $slot {
            let __cli_parsed = $crate::__cli_parse_item!(
                $lt,
                <$fty as $crate::RepeatSlot>::Item,
                $parser,
                $expected,
                $raw,
                $pos_name
            );
            if !$crate::RepeatSlot::push_item($fident, __cli_parsed) {
                return ::core::result::Result::Err($crate::CliError::TooManyValues {
                    name: $pos_name,
                    max: <$fty as $crate::RepeatSlot>::CAPACITY,
                });
            }
            return ::core::result::Result::Ok(true);
        }
        $slot = $slot.saturating_add(1);
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_finish_field {
    ($lt:lifetime, false, flag, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        $fident
    };
    ($lt:lifetime, false, count, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        $fident
    };
    ($lt:lifetime, false, opt, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        $fident
    };
    ($lt:lifetime, false, repeat, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        $fident
    };
    ($lt:lifetime, true, opt, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        $fident
    };
    ($lt:lifetime, true, repeat, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        $fident
    };
    ($lt:lifetime, false, value, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, [ some($def_expr:expr) ]) => {
        match $fident {
            ::core::option::Option::Some(__cli_v) => __cli_v,
            ::core::option::Option::None => $def_expr,
        }
    };
    ($lt:lifetime, false, value, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, [ none ]) => {
        $fident.ok_or($crate::CliError::MissingRequired {
            name: $crate::__cli_field_label!($long, $short, $fident),
        })?
    };
    ($lt:lifetime, true, value, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, [ some($def_expr:expr) ]) => {
        match $fident {
            ::core::option::Option::Some(__cli_v) => __cli_v,
            ::core::option::Option::None => $def_expr,
        }
    };
    ($lt:lifetime, true, value, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, [ none ]) => {
        $fident.ok_or($crate::CliError::MissingRequired {
            name: $crate::__cli_pos_name!($vname, $fident),
        })?
    };
    ($lt:lifetime, false, flatten, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        <$fty as $crate::CliArgs<$lt>>::finish($fident)?
    };
    ($lt:lifetime, false, subcommand, $fident:ident, $fty:ty, $long:tt, $short:tt, $vname:tt, $def:tt) => {
        match $fident {
            ::core::option::Option::Some(__cli_cmd) => __cli_cmd,
            ::core::option::Option::None => <$fty as $crate::CliSubcommand<$lt>>::missing()?,
        }
    };
}

// ============================================================================
// Top-Level `CliArgs` Implementation Emitter
// ============================================================================

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_args_impl_body {
    (
        lt: $lt:lifetime,
        s_name: $s_name:tt,
        s_about: $s_about:tt,
        s_docs: $s_docs:tt,
        s_version: $s_version:tt,
        name: $name:ident,
        fields: [
            $(
                {
                    attrs: $fattrs:tt,
                    vis: $fvis:vis,
                    ident: $fident:ident,
                    ty: $fty:ty $(,)?
                }
            )*
        ],
    ) => {
        const SPEC: $crate::CommandSpec = $crate::CommandSpec {
            name: $crate::__cli_pascal_name!($s_name, $name),
            about: $crate::__cli_doc_str!($s_about, $s_docs),
            version: $crate::__cli_opt_str!($s_version),
            args: &$crate::__private::compact_some::<
                $crate::ArgSpec,
                {
                    0usize $( + $crate::__cli_field_eval! {
                        action: count_arg, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                    } )*
                },
            >(
                &[
                    $(
                        $crate::__cli_field_eval! {
                            action: opt_arg_spec, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                        },
                    )*
                ],
                $crate::__private::DUMMY_ARG,
            ),
            positionals: &$crate::__private::compact_some::<
                $crate::PositionalSpec,
                {
                    0usize $( + $crate::__cli_field_eval! {
                        action: count_pos, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                    } )*
                },
            >(
                &[
                    $(
                        $crate::__cli_field_eval! {
                            action: opt_pos_spec, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                        },
                    )*
                ],
                $crate::__private::DUMMY_POS,
            ),
            flattened: &$crate::__private::compact_some::<
                &'static $crate::CommandSpec,
                {
                    0usize $( + $crate::__cli_field_eval! {
                        action: count_flat, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                    } )*
                },
            >(
                &[
                    $(
                        $crate::__cli_field_eval! {
                            action: opt_flat_spec, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                        },
                    )*
                ],
                &$crate::CommandSpec::EMPTY,
            ),
            subcommands: $crate::__private::first_subcommand(&[
                $(
                    $crate::__cli_field_eval! {
                        action: opt_sub_spec, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                    },
                )*
            ])
            .0,
            subcommand_required: $crate::__private::first_subcommand(&[
                $(
                    $crate::__cli_field_eval! {
                        action: opt_sub_spec, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                    },
                )*
            ])
            .1,
        };

        type State = $crate::__private::Cons<
            usize,
            $crate::__cli_state_ty!($lt, [
                $( { attrs: $fattrs, vis: $fvis, ident: $fident, ty: $fty } )*
            ]),
        >;

        #[allow(
            clippy::too_many_lines,
            clippy::cognitive_complexity,
            unused_variables,
            unused_mut,
            unreachable_code
        )]
        fn apply_long(
            __cli_state: &mut Self::State,
            __cli_name: &$lt [u8],
            __cli_value: ::core::option::Option<&$lt [u8]>,
        ) -> ::core::result::Result<bool, $crate::CliError<$lt>> {
            let $crate::__private::Cons(
                ref mut __cli_pos_idx,
                $crate::__cli_state_pat_mut!([ $( $fident )* ]),
            ) = *__cli_state;

            $(
                $crate::__cli_field_eval! {
                    action: apply_long_own, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_name, __cli_value)
                }
            )*

            $(
                $crate::__cli_field_eval! {
                    action: apply_long_flat, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_name, __cli_value)
                }
            )*

            ::core::result::Result::Ok(false)
        }

        #[allow(
            clippy::too_many_lines,
            clippy::cognitive_complexity,
            unused_variables,
            unused_mut,
            unreachable_code
        )]
        fn apply_short(
            __cli_state: &mut Self::State,
            __cli_ch: u8,
            __cli_value: ::core::option::Option<&$lt [u8]>,
        ) -> ::core::result::Result<bool, $crate::CliError<$lt>> {
            let $crate::__private::Cons(
                ref mut __cli_pos_idx,
                $crate::__cli_state_pat_mut!([ $( $fident )* ]),
            ) = *__cli_state;

            $(
                $crate::__cli_field_eval! {
                    action: apply_short_own, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_ch, __cli_value)
                }
            )*

            $(
                $crate::__cli_field_eval! {
                    action: apply_short_flat, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_ch, __cli_value)
                }
            )*

            ::core::result::Result::Ok(false)
        }

        #[allow(
            clippy::too_many_lines,
            clippy::cognitive_complexity,
            unused_variables,
            unused_mut,
            unreachable_code
        )]
        fn apply_positional(
            __cli_state: &mut Self::State,
            __cli_arg: &$lt [u8],
        ) -> ::core::result::Result<bool, $crate::CliError<$lt>> {
            let $crate::__private::Cons(
                ref mut __cli_pos_idx,
                $crate::__cli_state_pat_mut!([ $( $fident )* ]),
            ) = *__cli_state;
            let mut __cli_slot: usize = 0;

            $(
                $crate::__cli_field_eval! {
                    action: apply_pos_own, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_arg, __cli_pos_idx, __cli_slot)
                }
            )*

            $(
                $crate::__cli_field_eval! {
                    action: apply_pos_flat, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_arg)
                }
            )*

            ::core::result::Result::Ok(false)
        }

        #[allow(
            clippy::too_many_lines,
            clippy::cognitive_complexity,
            unused_variables,
            unused_mut,
            unreachable_code
        )]
        fn apply_subcommand<__CliIter>(
            __cli_state: &mut Self::State,
            __cli_name: &$lt [u8],
            __cli_program: ::core::option::Option<&$lt [u8]>,
            __cli_path: &mut $crate::HelpPath,
            __cli_iter: &mut __CliIter,
        ) -> ::core::result::Result<$crate::SubcommandOutcome<$lt>, $crate::CliError<$lt>>
        where
            __CliIter: ::core::iter::Iterator<Item = &$lt [u8]>,
        {
            let $crate::__private::Cons(
                ref mut __cli_pos_idx,
                $crate::__cli_state_pat_mut!([ $( $fident )* ]),
            ) = *__cli_state;

            $(
                $crate::__cli_field_eval! {
                    action: apply_sub, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty,
                    extra: (__cli_name, __cli_program, __cli_path, __cli_iter)
                }
            )*

            ::core::result::Result::Ok($crate::SubcommandOutcome::NotSupported)
        }

        #[allow(
            clippy::too_many_lines,
            clippy::cognitive_complexity,
            unused_variables
        )]
        fn finish(__cli_state: Self::State) -> ::core::result::Result<Self, $crate::CliError<$lt>> {
            let $crate::__private::Cons(
                _pos_idx,
                $crate::__cli_state_pat_owned!([ $( $fident )* ]),
            ) = __cli_state;

            ::core::result::Result::Ok(Self {
                $(
                    $fident: $crate::__cli_field_eval! {
                        action: finish, lt: $lt, attrs: $fattrs, ident: $fident, ty: $fty, extra: ()
                    },
                )*
            })
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cli_args_emit_all {
    (
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: [ $lt:lifetime ], fields: $fields:tt,
    ) => {
        $crate::__cli_emit_struct! {
            s_kept: $s_kept, vis: $vis, name: $name, lt: [ $lt ],
            rem: $fields, out: [],
        }

        impl<$lt> $crate::CliArgs<$lt> for $name<$lt> {
            $crate::__cli_args_impl_body! {
                lt: $lt,
                s_name: $s_name,
                s_about: $s_about,
                s_docs: $s_docs,
                s_version: $s_version,
                name: $name,
                fields: $fields,
            }
        }

        impl $name<'static> {
            /// Parses arguments directly from startup [`ProcessArgs`](carbyne_sys::ProcessArgs)
            /// with zero heap allocation.
            #[allow(dead_code)]
            $vis fn parse(
                args: $crate::__private::ProcessArgs,
            ) -> ::core::result::Result<$crate::ParseOutcome<'static, Self>, $crate::CliError<'static>> {
                $crate::parse_process_args::<Self>(args)
            }

            /// Formats this command's `--help` reference into `out` with zero heap allocation.
            #[allow(dead_code)]
            $vis fn format_help(
                bin_name: &[u8],
                out: &mut $crate::__private::ByteBuf<'_>,
            ) -> ::core::result::Result<(), $crate::__private::CapError> {
                <Self as $crate::CliArgs<'static>>::write_help(bin_name, out)
            }
        }

        impl<$lt> $name<$lt> {
            /// Parses arguments from an explicit `argv` slice (including `argv[0]`) with zero
            /// heap allocation.
            #[allow(dead_code)]
            $vis fn parse_slice(
                argv: &$lt [&$lt [u8]],
            ) -> ::core::result::Result<$crate::ParseOutcome<$lt, Self>, $crate::CliError<$lt>> {
                <Self as $crate::CliArgs<$lt>>::parse_argv(argv)
            }
        }
    };
    (
        s_kept: $s_kept:tt, s_docs: $s_docs:tt,
        s_name: $s_name:tt, s_about: $s_about:tt, s_version: $s_version:tt,
        vis: $vis:vis, name: $name:ident, lt: [], fields: $fields:tt,
    ) => {
        $crate::__cli_emit_struct! {
            s_kept: $s_kept, vis: $vis, name: $name, lt: [],
            rem: $fields, out: [],
        }

        impl<'__cli> $crate::CliArgs<'__cli> for $name {
            $crate::__cli_args_impl_body! {
                lt: '__cli,
                s_name: $s_name,
                s_about: $s_about,
                s_docs: $s_docs,
                s_version: $s_version,
                name: $name,
                fields: $fields,
            }
        }

        impl $name {
            /// Parses arguments directly from startup [`ProcessArgs`](carbyne_sys::ProcessArgs)
            /// with zero heap allocation.
            #[allow(dead_code)]
            $vis fn parse(
                args: $crate::__private::ProcessArgs,
            ) -> ::core::result::Result<$crate::ParseOutcome<'static, Self>, $crate::CliError<'static>> {
                $crate::parse_process_args::<Self>(args)
            }

            /// Parses arguments from an explicit `argv` slice (including `argv[0]`) with zero
            /// heap allocation.
            #[allow(dead_code)]
            $vis fn parse_slice<'__cli>(
                argv: &'__cli [&'__cli [u8]],
            ) -> ::core::result::Result<$crate::ParseOutcome<'__cli, Self>, $crate::CliError<'__cli>> {
                <Self as $crate::CliArgs<'__cli>>::parse_argv(argv)
            }

            /// Formats this command's `--help` reference into `out` with zero heap allocation.
            #[allow(dead_code)]
            $vis fn format_help(
                bin_name: &[u8],
                out: &mut $crate::__private::ByteBuf<'_>,
            ) -> ::core::result::Result<(), $crate::__private::CapError> {
                <Self as $crate::CliArgs<'static>>::write_help(bin_name, out)
            }
        }
    };
}
