#!/usr/bin/env python3

def base_skip(height):
    size = (1 << (height + 1).bit_length()) - 1   # perfect tree holding 0..height
    start = 0       # first entry of the current subtree
    skip = 0        # start of the last subtree we entered from the right
    while height != start + size - 1: # until height is subtree's root
        size //= 2
        if height >= start + size: # height is in the right half
            if size > 1:
                skip = start
            start += size
    if size == 1: # leaf
        return skip
    else: # inner node: its left child
        return height - (size + 1) // 2

for h in range(31):
    print(f"{h}: {base_skip(h)}")






