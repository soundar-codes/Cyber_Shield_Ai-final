package org.cybershield.lab;
import static org.junit.Assert.*;
import java.io.*;
import org.junit.Test;

public class AudioConsentTest {
    @Test public void deniedBeforeFirstByte() {
        ByteArrayInputStream source=new ByteArrayInputStream(new byte[44]);
        assertThrows(IOException.class,()->AudioWindow.activeFrames(source,()->false));
        assertEquals(44,source.available());
    }
    @Test public void malformedHeaderRejected(){
        assertThrows(IOException.class,()->AudioWindow.activeFrames(new ByteArrayInputStream(new byte[44]),()->true));
    }

    @Test public void revokingDuringSpeechStopsNextFrameAndWipesBuffer() {
        java.nio.ByteBuffer b=java.nio.ByteBuffer.allocate(1324).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x46464952).putInt(1316).putInt(0x45564157).putInt(0x20746d66).putInt(16)
         .putInt(65537).putInt(16000).putInt(32000).putShort((short)2).putShort((short)16)
         .putInt(0x61746164).putInt(1280).putShort((short)777);
        java.util.concurrent.atomic.AtomicBoolean consent=new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.List<byte[]> seen=new java.util.ArrayList<>();
        assertThrows(IOException.class,()->AudioWindow.process(new ByteArrayInputStream(b.array()),
                consent::get,frame->{seen.add(frame);consent.set(false);}));
        assertEquals(1,seen.size());
        assertArrayEquals(new byte[640],seen.get(0));
    }
}
