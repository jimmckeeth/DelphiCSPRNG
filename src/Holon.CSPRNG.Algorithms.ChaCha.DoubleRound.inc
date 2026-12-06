// Ported from ChaChaPascal (Holon.ChaCha.DoubleRound.inc). SPDX-License-Identifier: AGPL-3.0-or-later
// One ChaCha double round (column round + diagonal round) on the locals
// x0..x15. Included inside the round loop of every Pascal kernel so the
// permutation is written exactly once. The four quarter-rounds of each half
// are interleaved step by step to expose instruction-level parallelism.

// Column round: QR(0,4,8,12) QR(1,5,9,13) QR(2,6,10,14) QR(3,7,11,15)
x0 := x0 + x4;  x1 := x1 + x5;  x2 := x2 + x6;  x3 := x3 + x7;
x12 := Rotl32(x12 xor x0, 16); x13 := Rotl32(x13 xor x1, 16);
x14 := Rotl32(x14 xor x2, 16); x15 := Rotl32(x15 xor x3, 16);
x8 := x8 + x12; x9 := x9 + x13; x10 := x10 + x14; x11 := x11 + x15;
x4 := Rotl32(x4 xor x8, 12);  x5 := Rotl32(x5 xor x9, 12);
x6 := Rotl32(x6 xor x10, 12); x7 := Rotl32(x7 xor x11, 12);
x0 := x0 + x4;  x1 := x1 + x5;  x2 := x2 + x6;  x3 := x3 + x7;
x12 := Rotl32(x12 xor x0, 8); x13 := Rotl32(x13 xor x1, 8);
x14 := Rotl32(x14 xor x2, 8); x15 := Rotl32(x15 xor x3, 8);
x8 := x8 + x12; x9 := x9 + x13; x10 := x10 + x14; x11 := x11 + x15;
x4 := Rotl32(x4 xor x8, 7);  x5 := Rotl32(x5 xor x9, 7);
x6 := Rotl32(x6 xor x10, 7); x7 := Rotl32(x7 xor x11, 7);

// Diagonal round: QR(0,5,10,15) QR(1,6,11,12) QR(2,7,8,13) QR(3,4,9,14)
x0 := x0 + x5;  x1 := x1 + x6;  x2 := x2 + x7;  x3 := x3 + x4;
x15 := Rotl32(x15 xor x0, 16); x12 := Rotl32(x12 xor x1, 16);
x13 := Rotl32(x13 xor x2, 16); x14 := Rotl32(x14 xor x3, 16);
x10 := x10 + x15; x11 := x11 + x12; x8 := x8 + x13; x9 := x9 + x14;
x5 := Rotl32(x5 xor x10, 12); x6 := Rotl32(x6 xor x11, 12);
x7 := Rotl32(x7 xor x8, 12);  x4 := Rotl32(x4 xor x9, 12);
x0 := x0 + x5;  x1 := x1 + x6;  x2 := x2 + x7;  x3 := x3 + x4;
x15 := Rotl32(x15 xor x0, 8); x12 := Rotl32(x12 xor x1, 8);
x13 := Rotl32(x13 xor x2, 8); x14 := Rotl32(x14 xor x3, 8);
x10 := x10 + x15; x11 := x11 + x12; x8 := x8 + x13; x9 := x9 + x14;
x5 := Rotl32(x5 xor x10, 7); x6 := Rotl32(x6 xor x11, 7);
x7 := Rotl32(x7 xor x8, 7);  x4 := Rotl32(x4 xor x9, 7);
