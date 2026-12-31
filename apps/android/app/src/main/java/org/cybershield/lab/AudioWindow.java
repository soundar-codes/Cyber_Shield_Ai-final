package org.cybershield.lab;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

/** Lab-only PCM signal check. No speech recognition, speaker analysis or risk output. */
public final class AudioWindow {
    private AudioWindow() {}
    // Canonical WAV, mono 16 kHz 16-bit, 20 ms frames, up to 30 seconds.
    public static int activeFrames(InputStream source, BooleanSupplier allowed) throws IOException {
        return process(source, allowed, data -> {});
    }
    static int process(InputStream source, BooleanSupplier allowed, java.util.function.Consumer<byte[]> consume) throws IOException {
        byte[] block = new byte[640];
        try {
            read(source, block, 44, allowed);
            ByteBuffer h = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
            int length = h.getInt(40);
            if (h.getInt(0)!=0x46464952 || h.getInt(4)!=length+36 ||
                h.getInt(8)!=0x45564157 || h.getInt(12)!=0x20746d66 ||
                h.getInt(16)!=16 || h.getShort(20)!=1 || h.getShort(22)!=1 ||
                h.getInt(24)!=16000 || h.getInt(28)!=32000 || h.getShort(32)!=2 ||
                h.getShort(34)!=16 || h.getInt(36)!=0x61746164 ||
                length<640 || length>960000 || length%640!=0)
                throw new IOException("Unsupported WAV");
            int active=0;
            for(int remaining=length; remaining>0; remaining-=640) {
                read(source,block,640,allowed);
                if(!allowed.getAsBoolean()) throw new IOException("Stopped");
                consume.accept(block);
                long energy=0;
                for(int i=0;i<640;i+=2) {
                    long v=h.getShort(i);
                    energy+=v*v;
                }
                if(energy>320L*500*500) active++;
            }
            if(!allowed.getAsBoolean()) throw new IOException("Stopped");
            return active;
        } finally {
            Arrays.fill(block,(byte)0);
        }
    }
    private static void read(InputStream in, byte[] buffer, int size, BooleanSupplier allowed) throws IOException {
        int offset=0;
        while(offset<size) {
            if(!allowed.getAsBoolean()) throw new IOException("Stopped");
            int n=in.read(buffer,offset,size-offset);
            if(n<=0) throw new IOException("Incomplete WAV");
            offset+=n;
        }
    }
}
