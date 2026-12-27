fn find(xs: &[i32], t: i32) -> Option<usize> { xs.iter().position(|&x| x == t) }
fn main() {
    let xs = vec![1, 2, 3];
    let i = find(&xs, 99).unwrap();   // panic: None.unwrap()
    println!("{}", xs[i]);
}
