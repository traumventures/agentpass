use std::alloc::{GlobalAlloc, Layout, System};

/// Wipes every heap block before it is freed. Secrets pass through buffers of
/// other crates that never zero them (age's StreamWriter keeps a sealed vault
/// key in a plain 64 KiB `Vec`), and freed heap memory stays readable in the
/// daemon until it is reused. The default `realloc` goes through `dealloc`,
/// so grown buffers are wiped too.
struct WipeOnFree;

// SAFETY: forwards to `System`; the wipe only touches the block being freed,
// which the caller still owns until `System.dealloc` returns.
unsafe impl GlobalAlloc for WipeOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(ptr, layout.size()));
            System.dealloc(ptr, layout)
        }
    }
}

#[global_allocator]
static ALLOC: WipeOnFree = WipeOnFree;

fn main() {
    std::process::exit(agentpass::cli::main());
}
