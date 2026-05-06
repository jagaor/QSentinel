import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;

public class VulnerableJava {

    public static void rsaKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        kpg.generateKeyPair();
    }

    public static void ecKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.generateKeyPair();
    }

    public static void dsaKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
        kpg.initialize(1024);
        kpg.generateKeyPair();
    }

    public static byte[] sha1Digest(byte[] in) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(in);
    }

    public static Signature sigEcdsa() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }
}
