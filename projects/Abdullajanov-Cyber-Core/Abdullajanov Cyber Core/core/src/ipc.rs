// ============================================================
// abjsec-ipc: Shared Memory Ring Buffer
// Lock-free SPSC (Single Producer, Single Consumer)
// ============================================================
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::mem::MaybeUninit;

const BUFFER_SIZE: usize = 1024 * 1024; // 1MB buffer
const MAX_MSG_SIZE: usize = 65536;

#[repr(C, align(64))]
pub struct RingBuffer {
    buffer: Vec<MaybeUninit<u8>>,
    write_index: AtomicUsize,
    read_index: AtomicUsize,
    capacity: usize,
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.next_power_of_two();
        Self {
            buffer: (0..cap).map(|_| MaybeUninit::uninit()).collect(),
            write_index: AtomicUsize::new(0),
            read_index: AtomicUsize::new(0),
            capacity: cap,
        }
    }

    fn mask(&self, val: usize) -> usize {
        val & (self.capacity - 1)
    }

    pub fn try_push(&self, data: &[u8]) -> Result<(), &'static str> {
        if data.len() > MAX_MSG_SIZE {
            return Err("Message too large");
        }

        let write = self.write_index.load(Ordering::Acquire);
        let read = self.read_index.load(Ordering::Relaxed);
        let total_len = data.len() + 4; // +4 for length header

        if write - read + total_len > self.capacity {
            return Err("Buffer full");
        }

        unsafe {
            // Write length header (4 bytes)
            let len_bytes = (data.len() as u32).to_le_bytes();
            for (i, &b) in len_bytes.iter().enumerate() {
                self.buffer[self.mask(write + i)] = MaybeUninit::new(b);
            }

            // Write data
            for (i, &b) in data.iter().enumerate() {
                self.buffer[self.mask(write + 4 + i)] = MaybeUninit::new(b);
            }

            // Atomic store fence
            std::sync::atomic::fence(Ordering::Release);
            self.write_index.store(write + total_len, Ordering::Release);
        }

        Ok(())
    }

    pub fn try_pop(&self) -> Option<Vec<u8>> {
        let write = self.write_index.load(Ordering::Acquire);
        let read = self.read_index.load(Ordering::Relaxed);

        if write == read {
            return None; // Empty
        }

        unsafe {
            // Read length header
            let mut len_bytes = [0u8; 4];
            for (i, b) in len_bytes.iter_mut().enumerate() {
                *b = self.buffer[self.mask(read + i)].assume_init();
            }
            let msg_len = u32::from_le_bytes(len_bytes) as usize;

            // Read data
            let mut data = vec![0u8; msg_len];
            for (i, b) in data.iter_mut().enumerate() {
                *b = self.buffer[self.mask(read + 4 + i)].assume_init();
            }

            std::sync::atomic::fence(Ordering::Acquire);
            self.read_index.store(read + 4 + msg_len, Ordering::Release);

            Some(data)
        }
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.write_index.load(Ordering::Relaxed) == self.read_index.load(Ordering::Relaxed)
    }

    /// Available space
    pub fn available(&self) -> usize {
        let write = self.write_index.load(Ordering::Relaxed);
        let read = self.read_index.load(Ordering::Relaxed);
        self.capacity - (write - read)
    }
}

unsafe impl Send for RingBuffer {}
unsafe impl Sync for RingBuffer {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ring_buffer_basic() {
        let buf = RingBuffer::new(4096);
        assert!(buf.try_push(b"hello").is_ok());
        assert!(buf.try_push(b"world").is_ok());
        assert_eq!(buf.try_pop(), Some(b"hello".to_vec()));
        assert_eq!(buf.try_pop(), Some(b"world".to_vec()));
        assert_eq!(buf.try_pop(), None);
    }

    #[test]
    fn test_ring_buffer_large_msg() {
        let buf = RingBuffer::new(65536 * 4);
        let data = vec![0xABu8; 50000];
        assert!(buf.try_push(&data).is_ok());
        assert_eq!(buf.try_pop(), Some(data));
    }
}