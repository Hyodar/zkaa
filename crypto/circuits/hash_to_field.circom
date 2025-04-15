pragma circom 2.1.6;

include "circomlib/circuits/bitify.circom";
include "circomlib/poseidon.circom";

// Recursively computes a Merkle root using Poseidon hash.
// Hashes inputs in chunks of size 'degree'. If the number of inputs
// is <= degree, it computes a single hash. Otherwise, it hashes each
// chunk and recursively calls itself with the resulting hashes.
// n: Number of input signals.
// degree: The number of inputs to hash in each Poseidon call (Merkle tree degree).
template PoseidonMerkleTree(n, degree) {
    assert(n > 0);
    assert(degree > 1); // Degree must be at least 2 for a tree structure

    signal input in[n];
    signal output out;

    if (n <= degree) {
        // Base case: If inputs fit within a single hash, compute it directly.
        component hasher = Poseidon(n);
        for (var i = 0; i < n; i++) {
            hasher.inputs[i] <== in[i];
        }
        out <== hasher.out;
    } else {
        // Recursive case: Chunk, hash, and process the next level.
        var numChunks = (n + degree - 1) \ degree; // Ceiling division

        signal intermediateHashes[numChunks];
        component chunkHashers[numChunks];

        var currentInputIndex = 0;
        for (var i = 0; i < numChunks; i++) {
            var chunkSize;
            // Determine the size of the current chunk (last chunk might be smaller)
            if (currentInputIndex + degree <= n) {
                chunkSize = degree;
            } else {
                chunkSize = n - currentInputIndex;
            }

            // Instantiate Poseidon for the current chunk
            chunkHashers[i] = Poseidon(chunkSize);
            for (var j = 0; j < chunkSize; j++) {
                chunkHashers[i].inputs[j] <== in[currentInputIndex];
                currentInputIndex++;
            }
            intermediateHashes[i] <== chunkHashers[i].out; // Store the hash result
        }

        // Recursively hash the intermediate hashes
        component recursiveHasher = PoseidonMerkleTree(numChunks, degree);
        for(var i = 0; i < numChunks; i++) {
            recursiveHasher.in[i] <== intermediateHashes[i];
        }
        out <== recursiveHasher.out; // Final output is the root of the recursive call
    }
} 

// Converts n signals of inWidth bits each into a sequence of bits,
// repacks these bits into signals of packWidth bits each (padding if needed),
// and computes the Poseidon hash of the packed signals.
// Equivalent to the Rust `hash_to_field` function.
template HashToField(n, inWidth, packWidth) {
    assert(packWidth > 0);
    signal input in[n];
    signal output out;

    var totalBits = n * inWidth;
    var packedLength = (totalBits + packWidth - 1) \ packWidth; // Ceiling division

    // 1. Convert inputs to bits
    signal bits[totalBits];
    component num2Bits[n];
    for (var i = 0; i < n; i++) {
        num2Bits[i] = Num2Bits(inWidth);
        num2Bits[i].in <== in[i];
        for (var j = 0; j < inWidth; j++) {
            // big endian
            bits[i * inWidth + j] <== num2Bits[i].out[inWidth -1 -j];
        }
    }

    // 2. Repack bits into packWidth chunks
    signal packed[packedLength];
    component bits2Num[packedLength];
    for (var i = 0; i < packedLength; i++) {
        bits2Num[i] = Bits2Num(packWidth);
        // Process bits in reverse chunks (rchunks)
        // Start from the end of the bits array and work backwards
        for (var j = 0; j < packWidth; j++) {
            var bitPosition = totalBits - 1 - (i * packWidth + j);
            if (bitPosition >= 0) {
                bits2Num[i].in[j] <== bits[bitPosition];
            } else {
                // Pad with 0 if we exceed totalBits
                bits2Num[i].in[j] <== 0;
            }
        }
        packed[packedLength - 1 - i] <== bits2Num[i].out;
    }

    // 3. Compute Poseidon hash of packed elements
    component hasher = PoseidonMerkleTree(packedLength, 16);
    for (var i = 0; i < packedLength; i++) {
        hasher.in[i] <== packed[i];
    }

    out <== hasher.out;
}

template HashToFieldTest() {
    signal input in[32];
    signal output out;

    component hasher = HashToField(32, 64, 248);
    for (var i = 0; i < 32; i++) {
        hasher.in[i] <== in[i];
    }
    out <== hasher.out;
}

component main = HashToFieldTest();

/*
INPUT = {
    "in": []
}
*/
