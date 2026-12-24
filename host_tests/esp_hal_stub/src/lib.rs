#![allow(dead_code)]
pub struct Blocking;
pub mod flash {
    pub struct Flash<'a, M>(core::marker::PhantomData<&'a M>);
    impl<M> Flash<'_, M> {
        pub fn read<T>(&mut self, _offset: u32, _buf: &mut [T]) -> Result<(), ()> {
            Err(())
        }
        pub unsafe fn erase(&mut self, _a: u32, _b: u32) -> Result<(), ()> {
            Err(())
        }
        pub unsafe fn write<T>(&mut self, _a: u32, _b: &[T]) -> Result<(), ()> {
            Err(())
        }
    }
}
