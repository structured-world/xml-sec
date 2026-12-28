//! The element view one start-tag renderer reads, whatever holds the element.

use super::prefix::element_prefix;
use super::{C14nError, NodeVisibility};
use crate::xml::dom::storage::Storage;
use crate::xml::dom::{Attribute, Namespace, Node};

/// One attribute that is no namespace declaration. Each part is read when
/// asked for: most attributes are passed over by name or by the node-set.
pub(crate) trait AttributeView<'n>: Copy {
    fn namespace(self) -> Option<&'n str>;
    fn name(self) -> &'n str;
    /// The lexical prefix, empty when the attribute has none.
    fn lexical_prefix(self) -> &'n str;
    fn value(self) -> &'n str;
}

/// One namespace binding in scope of an element.
pub(crate) trait NamespaceView<'n>: Copy {
    /// Empty for the default namespace.
    fn prefix(self) -> &'n str;
    /// Empty when the default namespace is undeclared.
    fn uri(self) -> &'n str;
}

impl<'n, D: Storage> AttributeView<'n> for Attribute<'n, D> {
    #[inline]
    fn namespace(self) -> Option<&'n str> {
        Attribute::namespace(self)
    }

    #[inline]
    fn name(self) -> &'n str {
        Attribute::name(self)
    }

    #[inline]
    fn lexical_prefix(self) -> &'n str {
        self.prefix().unwrap_or_default()
    }

    #[inline]
    fn value(self) -> &'n str {
        Attribute::value(self)
    }
}

impl<'n, D: Storage> NamespaceView<'n> for Namespace<'n, D> {
    #[inline]
    fn prefix(self) -> &'n str {
        self.name().unwrap_or("")
    }

    #[inline]
    fn uri(self) -> &'n str {
        Namespace::uri(self)
    }
}

/// What canonicalization reads of an element and its ancestors to render the
/// element's start tag. Its text lives for `'n`.
pub(crate) trait ElementView<'n>: Copy {
    type Attribute: AttributeView<'n>;
    type Namespace: NamespaceView<'n>;

    /// Whether this is an element: the outermost ancestor may be a document.
    fn is_element(self) -> bool;
    fn parent(self) -> Option<Self>;
    fn local_name(self) -> &'n str;
    /// The lexical prefix, empty when the element has none.
    fn prefix(self) -> &'n str;
    fn attributes(self) -> impl Iterator<Item = Self::Attribute>;
    /// Every binding in scope, declared here or inherited, each prefix once.
    fn namespaces(self) -> impl Iterator<Item = Self::Namespace>;
}

impl<'n, D: Storage> ElementView<'n> for Node<'n, '_, D> {
    type Attribute = Attribute<'n, D>;
    type Namespace = Namespace<'n, D>;

    #[inline]
    fn is_element(self) -> bool {
        Node::is_element(&self)
    }

    #[inline]
    fn parent(self) -> Option<Self> {
        Node::parent(self)
    }

    #[inline]
    fn local_name(self) -> &'n str {
        self.tag_name().name()
    }

    #[inline]
    fn prefix(self) -> &'n str {
        element_prefix(self)
    }

    #[inline]
    fn attributes(self) -> impl Iterator<Item = Attribute<'n, D>> {
        Node::attributes(self)
    }

    #[inline]
    fn namespaces(self) -> impl Iterator<Item = Namespace<'n, D>> {
        Node::namespaces(self)
    }
}

/// The part of the document that is canonicalized, asked about the elements
/// of one view. Ordinals count within the view's own iterators.
pub(crate) trait Subset<'n, E: ElementView<'n>>: Copy {
    /// Whether nothing is left out, so no element has an omitted ancestor.
    fn is_whole_document(self) -> bool;
    fn contains_element(self, element: E) -> Result<bool, C14nError>;
    fn contains_attribute(
        self,
        owner: E,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<bool, C14nError>;
    fn contains_attribute_at(
        self,
        owner: E,
        ordinal: usize,
        attribute: E::Attribute,
    ) -> Result<bool, C14nError>;
    fn contains_namespace_at(
        self,
        owner: E,
        ordinal: usize,
        namespace: E::Namespace,
    ) -> Result<bool, C14nError>;
}

/// A node-set over the tree; `None` is the whole document.
impl<'n, D: Storage> Subset<'n, Node<'n, '_, D>> for Option<&dyn NodeVisibility<D>> {
    #[inline]
    fn is_whole_document(self) -> bool {
        self.is_none()
    }

    #[inline]
    fn contains_element(self, element: Node<'n, '_, D>) -> Result<bool, C14nError> {
        self.map_or(Ok(true), |set| set.contains_node(element))
    }

    #[inline]
    fn contains_attribute(
        self,
        owner: Node<'n, '_, D>,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<bool, C14nError> {
        self.map_or(Ok(true), |set| {
            set.contains_attribute(owner, namespace, name)
        })
    }

    #[inline]
    fn contains_attribute_at(
        self,
        owner: Node<'n, '_, D>,
        ordinal: usize,
        attribute: Attribute<'n, D>,
    ) -> Result<bool, C14nError> {
        self.map_or(Ok(true), |set| {
            set.contains_attribute_at(owner, ordinal, attribute)
        })
    }

    #[inline]
    fn contains_namespace_at(
        self,
        owner: Node<'n, '_, D>,
        ordinal: usize,
        namespace: Namespace<'n, D>,
    ) -> Result<bool, C14nError> {
        self.map_or(Ok(true), |set| {
            set.contains_namespace_at(owner, ordinal, namespace)
        })
    }
}
