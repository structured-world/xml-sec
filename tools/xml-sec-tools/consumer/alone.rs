//! An application that only transforms XML.

mod engine;

fn main() {
    engine::check();
    println!("the engine alone: output, resolver and limits hold");
}
