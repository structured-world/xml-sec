//! The `X509Data` template a signer fills in place: each child names a kind
//! of X.509 data, an empty child asks for that data to be generated from the
//! signing certificate, and a child with content is kept as it is
//! (`XMLDSig` 1.1 section 4.5.4 defines the children). An empty
//! `dsig11:X509Digest` names the digest to generate by its `Algorithm`.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};

use crate::document::owned_tree::{OwnedTree, TreeError, TreeNode, TreeNodeKind};

const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLDSIG11_NS: &str = "http://www.w3.org/2009/xmldsig11#";

#[cfg(test)]
mod tests;

/// A kind of `X509Data` child.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum X509DataChild {
    /// `X509Certificate`.
    Certificate,
    /// `X509SubjectName`.
    SubjectName,
    /// `X509IssuerSerial`.
    IssuerSerial,
    /// `X509SKI`.
    Ski,
    /// `dsig11:X509Digest`.
    Digest,
    /// `X509CRL`.
    Crl,
}

/// What an `X509Data` template asks a signer to write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct X509DataTemplate {
    /// The kinds of the empty children, to be generated.
    pub generated: BTreeSet<X509DataChild>,
    /// The kinds of the children with content, kept as they are.
    pub provided: BTreeSet<X509DataChild>,
    /// The `Algorithm` of the empty `X509Digest`, the digest to generate.
    pub digest_algorithm: Option<String>,
}

/// Why an `X509Data` template cannot be filled.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum X509DataTemplateError {
    /// The template names a node the tree does not hold.
    #[error(transparent)]
    Tree(#[from] TreeError),
    /// A second empty `X509Digest`: the signer could not tell which digest
    /// each asks for.
    #[error("the X509Data template has more than one empty X509Digest")]
    SecondEmptyDigest,
    /// The empty `X509Digest` names no digest algorithm: its `Algorithm` is
    /// missing or empty.
    #[error("the empty X509Digest has no Algorithm")]
    DigestWithoutAlgorithm,
}

/// The kind of the `X509Data` child `node`, `None` for any other element.
fn child_kind(tree: &OwnedTree, node: TreeNode) -> Result<Option<X509DataChild>, TreeError> {
    let kind = match (tree.namespace(node)?, tree.name(node)?) {
        (Some(XMLDSIG_NS), Some("X509Certificate")) => X509DataChild::Certificate,
        (Some(XMLDSIG_NS), Some("X509SubjectName")) => X509DataChild::SubjectName,
        (Some(XMLDSIG_NS), Some("X509IssuerSerial")) => X509DataChild::IssuerSerial,
        (Some(XMLDSIG_NS), Some("X509SKI")) => X509DataChild::Ski,
        (Some(XMLDSIG11_NS), Some("X509Digest")) => X509DataChild::Digest,
        (Some(XMLDSIG_NS), Some("X509CRL")) => X509DataChild::Crl,
        _ => return Ok(None),
    };
    Ok(Some(kind))
}

/// Whether `node` asks for its data to be generated: it has no element
/// child and its text is white space only (XML 1.0 section 2.3, S).
fn is_empty(tree: &OwnedTree, node: TreeNode) -> Result<bool, TreeError> {
    let mut child = tree.first_child(node)?;
    while let Some(current) = child {
        if tree.kind(current)? == TreeNodeKind::Element {
            return Ok(false);
        }
        child = tree.next_sibling(current)?;
    }
    Ok(tree
        .text_content(node)?
        .chars()
        .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')))
}

/// Read the `X509Data` template `node` of `tree`: which kinds of data its
/// children ask to generate or keep, and the algorithm of the digest to
/// generate. Children of other kinds are left to the caller.
///
/// # Errors
/// [`X509DataTemplateError::SecondEmptyDigest`] for two empty `X509Digest`
/// children, [`X509DataTemplateError::DigestWithoutAlgorithm`] for an empty
/// one without `Algorithm`, or the tree's refusal of a node it does not hold.
pub fn read_x509_data_template(
    tree: &OwnedTree,
    node: TreeNode,
) -> Result<X509DataTemplate, X509DataTemplateError> {
    let mut template = X509DataTemplate::default();
    let mut child = tree.first_child(node)?;
    while let Some(current) = child {
        if tree.kind(current)? == TreeNodeKind::Element
            && let Some(kind) = child_kind(tree, current)?
        {
            if is_empty(tree, current)? {
                if kind == X509DataChild::Digest {
                    if template.digest_algorithm.is_some() {
                        return Err(X509DataTemplateError::SecondEmptyDigest);
                    }
                    // XMLDSig 1.1 section 4.5.4.1: the digest algorithm is
                    // the required Algorithm attribute; an empty one names
                    // none.
                    let algorithm = tree
                        .attribute(current, "Algorithm", None)?
                        .filter(|algorithm| !algorithm.is_empty())
                        .ok_or(X509DataTemplateError::DigestWithoutAlgorithm)?;
                    template.digest_algorithm = Some(algorithm.to_string());
                }
                template.generated.insert(kind);
            } else {
                template.provided.insert(kind);
            }
        }
        child = tree.next_sibling(current)?;
    }
    Ok(template)
}
