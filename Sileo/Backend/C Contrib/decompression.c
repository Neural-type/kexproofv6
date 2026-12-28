//
//  Decompression.c
//  Sileo
//
//  Created by Amy While on 23/03/2023.
//  Copyright © 2023 Sileo Team. All rights reserved.
//

#include <bzlib.h>
#include <compression.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

uint8_t decompressGzip(FILE *input, FILE *output) {
    uint8_t inBuf[16384];
    uint8_t outBuf[16384];
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    uint32_t have = 0;

    z_stream stream;
    memset(&stream, 0, sizeof(stream));

    int32_t status = inflateInit2_(&stream, MAX_WBITS + 32, ZLIB_VERSION, sizeof(stream));
    if (status != Z_OK) {
        return 2;
    }
    uint8_t error = 0;
    do {
        stream.avail_in = (unsigned int)fread(inBuf, 1, sizeof(inBuf), input);
        if (ferror(input)) {
            error = 3;
            goto cleanup;
        }
        if (!stream.avail_in)
            break;
        stream.next_in = inBuf;
        do {
            stream.avail_out = sizeof(outBuf);
            stream.next_out = outBuf;
            status = inflate(&stream, Z_NO_FLUSH);
            switch (status) {
                case Z_NEED_DICT:
                    error = 4;
                    goto cleanup;
                case Z_DATA_ERROR:
                    error = 5;
                    goto cleanup;
                case Z_MEM_ERROR:
                    error = 6;
                    goto cleanup;
                case Z_STREAM_ERROR:
                    error = 7;
                    goto cleanup;
                default:
                    break;
            }
            have = (uint32_t)(sizeof(outBuf) - stream.avail_out);
            size_t wrote = fwrite(outBuf, 1, have, output);
            if (wrote != have) {
                error = 8;
                goto cleanup;
            }
        } while (stream.avail_out == 0);
    } while (status != Z_STREAM_END);

    if (status != Z_STREAM_END) {
        error = 9;
    }
cleanup:
    inflateEnd(&stream);
    return error;
}

uint8_t decompressXz(FILE *input, FILE *output, uint8_t type) {
    if (type != 0) {
        /* COMPRESSION_LZMA decodes .xz container format; legacy raw .lzma falls back to .bz2/.gz. */
        return 2;
    }

    compression_stream stream;
    memset(&stream, 0, sizeof(stream));
    if (compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA) != COMPRESSION_STATUS_OK) {
        return 1;
    }

    uint8_t inBuf[16384];
    uint8_t outBuf[16384];
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));

    stream.src_ptr = inBuf;
    stream.src_size = 0;
    stream.dst_ptr = outBuf;
    stream.dst_size = sizeof(outBuf);

    uint8_t error = 0;
    int flags = 0;
    while (1) {
        if (stream.src_size == 0 && !feof(input)) {
            size_t n = fread(inBuf, 1, sizeof(inBuf), input);
            if (ferror(input)) {
                error = 4;
                goto cleanup;
            }
            stream.src_ptr = inBuf;
            stream.src_size = n;
            if (feof(input)) {
                flags = COMPRESSION_STREAM_FINALIZE;
            }
        } else if (feof(input)) {
            flags = COMPRESSION_STREAM_FINALIZE;
        }

        compression_status status = compression_stream_process(&stream, flags);
        size_t have = sizeof(outBuf) - stream.dst_size;
        if (have > 0) {
            if (fwrite(outBuf, 1, have, output) != have) {
                error = 5;
                goto cleanup;
            }
            stream.dst_ptr = outBuf;
            stream.dst_size = sizeof(outBuf);
        }

        if (status == COMPRESSION_STATUS_END) {
            error = 0;
            goto cleanup;
        } else if (status == COMPRESSION_STATUS_ERROR) {
            error = 9;
            goto cleanup;
        } else if (stream.src_size == 0 && feof(input) && have == 0) {
            error = 9;
            goto cleanup;
        }
    }

cleanup:
    compression_stream_destroy(&stream);
    return error;
}

uint8_t decompressBzip(FILE *input, FILE *output) {
    uint8_t error = 0;
    uint8_t buf[4096];
    memset(buf, 0, sizeof(buf));

    int bzError = 0;
    BZFILE *bzf = BZ2_bzReadOpen(&bzError, input, 0, 0, NULL, 0);
    if (bzError != BZ_OK) {
        error = 1;
        goto cleanup;
    }
    while (bzError == BZ_OK) {
        int readBytes = BZ2_bzRead(&bzError, bzf, buf, sizeof(buf));
        if (bzError == BZ_OK || bzError == BZ_STREAM_END) {
            if (readBytes > 0) {
                size_t wrote = fwrite(buf, 1, (size_t)readBytes, output);
                if (wrote != (size_t)readBytes) {
                    error = 2;
                    goto cleanup;
                }
            }
        }
    }
    if (bzError != BZ_STREAM_END) {
        error = 3;
    }
cleanup:
    if (bzf) {
        BZ2_bzReadClose(&bzError, bzf);
    }
    return error;
}

uint8_t decompressZst(FILE *input, FILE *output) {
    (void)input;
    (void)output;
    return 1;
}
