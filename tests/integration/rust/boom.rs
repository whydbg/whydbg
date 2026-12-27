fn checkout(total: i64) {
    if total < 0 { panic!("negative total: {}", total); }
}
fn main() { checkout(-5); }
