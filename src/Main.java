import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.math.BigInteger;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

//TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or
// click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
public class Main {

    private static final BigInteger G = BigInteger.valueOf(2L);
    private static final BigInteger P = new BigInteger("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);
    private static final int PBKDF2_ITERS = 600000;
    private static final int KEY_BITS = 256;
    private static String PASSPHRASE;
    private static final SecureRandom RNG = new SecureRandom();

    public static void main(String[] args) throws Exception {
        try (ServerSocket serverSocket = new ServerSocket(8888)) {
            System.out.println("✅ Serveur démarré sur le port 8888. En attente de connexion...");

            Socket socket = serverSocket.accept();
            System.out.println("👋 Client connecté depuis " + socket.getInetAddress());

            // Création des flux d’entrée/sortie
            BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
            PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
            socket.setTcpNoDelay(true);

            //TIP The parameter Diffie-Hellman A received
            String lineA = in.readLine();
            if (lineA == null || !lineA.startsWith("A:")) {
                throw new IllegalArgumentException("❌ Le secrent n'est pas bon.");
            }

            BigInteger A = new BigInteger(1, b64dec(lineA.substring(2).trim()));
            System.out.println("✅ La variable partagée A est bien reçu");

            //TIP Create the parameter B and send it to the client
            BigInteger b = randomExponent(256);                     // random value of 256b (secret)
            BigInteger B = G.modPow(b, P);
            out.println("B:" + b64enc(toFixedLen(B, 256)));         // write in the client's output

            System.out.println("✅ La variable partagée B est bien envoyé");

            //TIP Generate the shared secret
            BigInteger Z = B.modPow(b, P);                              //did it need to be in Byte?
            //TIP Generate the AES secret key.
            //firstly we need to create the passphrase sha(g || p || A || B)
            byte[] transcriptHash = getTranscriptHash(A, B);
            byte[] salt = "phase3 aead key ".getBytes();

            PASSPHRASE = b64enc(transcriptHash);
            SecretKey aesKey = deriveAesKey(PASSPHRASE, salt, 600000, 256);

            //TIP Generate RSA pair key
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048, RNG);
            KeyPair rsaSrv =  kpg.generateKeyPair();
            byte[] pub = rsaSrv.getPublic().getEncoded();

            byte[] encryptedPub = gcmSeal(aesKey, transcriptHash, pub);
            String strEncPub = "PUBS:" + Base64.getEncoder().encodeToString(encryptedPub);

            System.out.println(strEncPub);
            System.out.println("aad:" + b64enc(transcriptHash));
            out.println(strEncPub);         // write in the client's output the encrypted public key

            //TIP Get the cipher RSA key (AES/GCM) and the cipher text (RSA/OAEP)
            String lineClientPubKey = in.readLine();
            String lineCT_RSA = in.readLine();
            System.out.println(lineClientPubKey);
            System.out.println(lineCT_RSA);

            //TIP Decode the key and the cipher text from base64
            byte[] decodeClientPubKey = b64dec(lineClientPubKey.substring(5).trim());
            byte[] decodeCT_RSA = b64dec(lineCT_RSA.substring(7).trim());

            //TIP Decipher the key with AES (gcmOpen)
            // and generate the encoded X.509 key
            byte[] clientBytePubKey = gcmOpen(aesKey, transcriptHash, decodeClientPubKey);
            PublicKey clientPubKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(clientBytePubKey));

            //TIP Decipher the message with the RSA server private key
            Cipher oaepDec = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            oaepDec.init(2, rsaSrv.getPrivate());                   //2 for decryption
            byte[] plainMessage = oaepDec.doFinal(decodeCT_RSA);

            //TIP Sign the message with RSA/PSS.
            // to sign there's 5 steps
            //1.Create the signature object
            Signature sig = Signature.getInstance("RSASSA-PSS");

            //2.Set the PSS parameters
            sig.setParameter(new PSSParameterSpec(
                    "SHA-256",                     // Hash algorithm for the message
                    "MGF1",                                 // Mask generation function
                    MGF1ParameterSpec.SHA256,               // Hash for MGF1
                    32,                                     // Salt length (32 bytes = SHA-256 output length)
                    1                                       // Trailer field (always 1 per RFC 8017)
            ));

            //3.Initialize for signing with private key
            sig.initSign(rsaSrv.getPrivate());

            //4.Add the Elements ti sign
            sig.update(plainMessage);

            //5.Sign the added elements
            byte[] signature = sig.sign();

            //TIP Generate SIG1 and SIG2 128B each one and cipher them with RSA client public key (RSA/OEAP)
            byte[] SIG1 = Arrays.copyOfRange(signature, 0, 128);
            byte[] SIG2 = Arrays.copyOfRange(signature, 128, 256);

            //Generate Encryption cypher with public the client's public key
            Cipher oaepEnc = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            oaepEnc.init(1, clientPubKey);

            //Encrypt the signatures
            byte[] cipherSIG1 = oaepEnc.doFinal(SIG1);
            byte[] cipherSIG2 = oaepEnc.doFinal(SIG2);

            //Generate base64 signature's cipher
            String strCSG1 = "SIG1:" + Base64.getEncoder().encodeToString(cipherSIG1);
            String strCSG2 = "SIG2:" + Base64.getEncoder().encodeToString(cipherSIG2);

            //Send the ciphered base64 signatures
            out.println(strCSG1);
            out.println(strCSG2);

            System.out.println("🎉 END");
            socket.close();
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    /**
     * This method is for generation aad and the passphrase
     * the difference is only in the base64 for passphrase
     * @param A
     * @param B
     * @return
     * @throws NoSuchAlgorithmException
     */
    private static byte[] getTranscriptHash(BigInteger A, BigInteger B) throws NoSuchAlgorithmException {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update(toFixedLen(G, 1));
        sha256.update(toFixedLen(P, 256));
        sha256.update(toFixedLen(A, 256));
        sha256.update(toFixedLen(B, 256));
        return sha256.digest();
    }


    private static BigInteger randomExponent(int bits) {
        return (new BigInteger(bits, RNG)).setBit(bits - 1);
    }

    private static String b64enc(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    private static byte[] toFixedLen(BigInteger x, int len) {
        byte[] t = x.toByteArray();
        if (t.length == len) {
            return t;
        } else if (t[0] == 0 && t.length == len + 1) {
            byte[] r = new byte[len];
            System.arraycopy(t, 1, r, 0, len);
            return r;
        } else {
            byte[] r = new byte[len];
            System.arraycopy(t, Math.max(0, t.length - len), r, len - Math.min(len, t.length), Math.min(len, t.length));
            return r;
        }
    }


    private static byte[] b64dec(String s) {
        return Base64.getDecoder().decode(s);
    }

    private static SecretKey deriveAesKey(String pass, byte[] salt, int iters, int bits) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pass.toCharArray(), salt, iters, bits);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] key = skf.generateSecret(spec).getEncoded();
        return new SecretKeySpec(key, "AES");
    }

    /**
     *Encrypt with AES in GCM method
     * @param aesKey AES Symmetric key
     * @param aad byte[] the Additional Auth Data
     * @param plaintext byte[] Text to cipher
     * @return the cipher text with nonce(IV)
     * @throws Exception
     */
    private static byte[] gcmSeal(SecretKey aesKey, byte[] aad, byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];                 // (1) Create a random 12-byte nonce (IV)
        RNG.nextBytes(nonce);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(1, aesKey, new GCMParameterSpec(128, nonce)); // (2) Init AES-GCM encryption (tag size = 128 bits)

        if (aad != null) {
            c.updateAAD(aad);                        // (3) Optional: add Additional Authenticated Data
        }

        byte[] ct = c.doFinal(plaintext);            // (4) Encrypt the data and get ciphertext + auth tag
        ByteBuffer bb = ByteBuffer.allocate(12 + ct.length);
        bb.put(nonce).put(ct);                       // (5) Concatenate nonce || ciphertext
        return bb.array();                           // (6) Return both together
    }

    /**
     *Decrypt with AES in GCM method
     * @param key AES key
     * @param aad byte[] the Additional Auth Data
     * @param blob byte[] Text to Decipher
     * @return The plain text
     * @throws Exception
     */
    private static byte[] gcmOpen(SecretKey key, byte[] aad, byte[] blob) throws Exception {
        if (blob.length < 28) {
            throw new AEADBadTagException("blob too short");
        } else {
            byte[] nonce = new byte[12];
            System.arraycopy(blob, 0, nonce, 0, 12);
            byte[] ct = new byte[blob.length - 12];
            System.arraycopy(blob, 12, ct, 0, ct.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(2, key, new GCMParameterSpec(128, nonce));
            if (aad != null) {
                c.updateAAD(aad);
            }

            return c.doFinal(ct);
        }
    }

}