import org.cybershield.lab.AudioWindow;
import java.io.*;
import java.nio.*;
import java.util.function.BooleanSupplier;

class AudioTest {
    static void reject(byte[] wav,BooleanSupplier ok) throws IOException {
        try {
            AudioWindow.activeFrames(new ByteArrayInputStream(wav),ok);
            throw new AssertionError();
        } catch(IOException expected) {}
    }
    public static void main(String[] args) throws IOException {
        ByteBuffer b=ByteBuffer.allocate(1324).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x46464952).putInt(1316).putInt(0x45564157).putInt(0x20746d66).putInt(16)
         .putInt(65537).putInt(16000).putInt(32000).putShort((short)2).putShort((short)16)
         .putInt(0x61746164).putInt(1280);
        for(int i=0;i<320;i++)b.putShort((short)(i%2==0?1000:-1000));
        if(AudioWindow.activeFrames(new ByteArrayInputStream(b.array()),()->true)!=1)throw new AssertionError();
        reject(b.array(),()->false);
        reject(new byte[10],()->true);
        reject(java.util.Arrays.copyOf(b.array(),700),()->true);
        b.putInt(40,960640).putInt(4,960676);
        reject(b.array(),()->true);
        System.out.println("PCM energy, consent stop, truncation and size checks passed");
    }
}
