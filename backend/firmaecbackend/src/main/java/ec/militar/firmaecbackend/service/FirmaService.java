package ec.militar.firmaecbackend.service;

import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.canvas.parser.PdfTextExtractor;
import com.itextpdf.kernel.pdf.canvas.parser.listener.LocationTextExtractionStrategy;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.DigestAlgorithms;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.PdfSignatureAppearance;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

@Service
public class FirmaService {

    private static final Logger LOGGER = LoggerFactory.getLogger(FirmaService.class);
    private static final int MAX_DOCUMENTOS = 150;
    private static final String PROVIDER_NAME = "BC";

    static {
        if (Security.getProvider(PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public boolean validarCertificado(MultipartFile p12File, String password) {
        try {
            validarArchivoP12(p12File);
            validarPassword(password);

            KeyStore keyStore = cargarKeyStore(p12File, password);
            obtenerMaterialFirma(keyStore, password);

            return true;
        } catch (Exception e) {
            LOGGER.warn("No fue posible validar el certificado: {}", e.getMessage());
            return false;
        }
    }

    public byte[] firmarPack(List<MultipartFile> pdfFiles, MultipartFile p12File,
                             String password, Map<String, Object> position) throws Exception {

        validarLoteDocumentos(pdfFiles);
        validarArchivoP12(p12File);
        validarPassword(password);

        KeyStore keyStore = cargarKeyStore(p12File, password);
        SigningMaterial signingMaterial = obtenerMaterialFirma(keyStore, password);

        ByteArrayOutputStream zipBaos = new ByteArrayOutputStream();

        try (ZipOutputStream zos = new ZipOutputStream(zipBaos)) {
            int index = 1;

            for (MultipartFile pdfFile : pdfFiles) {
                validarArchivoPdf(pdfFile);
                String originalName = obtenerNombreOriginal(pdfFile, index);
                String signedName = construirNombreFirmado(originalName);

                try (InputStream inputStream = pdfFile.getInputStream();
                     ByteArrayOutputStream signedPdfOutput = new ByteArrayOutputStream()) {

                    PdfReader reader = new PdfReader(inputStream);
                    PdfSigner signer = new PdfSigner(reader, signedPdfOutput, new StampingProperties().useAppendMode());

                    int totalPages = signer.getDocument().getNumberOfPages();
                    SignaturePlacement signaturePlacement = resolverUbicacionFirma(
                            signer.getDocument(),
                            position,
                            totalPages,
                            originalName
                    );

                    PdfSignatureAppearance appearance = signer.getSignatureAppearance();
                    appearance.setReason("Firmado electrónicamente con FirmaEC");
                    appearance.setLocation("Quito, Ecuador");
                    appearance.setPageRect(signaturePlacement.rectangle());
                    appearance.setPageNumber(signaturePlacement.pageNumber());
                    appearance.setRenderingMode(PdfSignatureAppearance.RenderingMode.DESCRIPTION);

                    signer.setFieldName(generarNombreCampoFirma(signer.getDocument(), index));
                    signer.setCertificationLevel(PdfSigner.NOT_CERTIFIED);

                    IExternalSignature externalSignature = new PrivateKeySignature(
                            signingMaterial.privateKey(),
                            DigestAlgorithms.SHA256,
                            PROVIDER_NAME
                    );
                    IExternalDigest digest = new BouncyCastleDigest();

                    signer.signDetached(
                            digest,
                            externalSignature,
                            signingMaterial.chain(),
                            null,
                            null,
                            null,
                            0,
                            PdfSigner.CryptoStandard.CMS
                    );

                    zos.putNextEntry(new ZipEntry(signedName));
                    zos.write(signedPdfOutput.toByteArray());
                    zos.closeEntry();

                    LOGGER.info("Documento firmado correctamente: {}", originalName);
                } catch (Exception e) {
                    LOGGER.error("Error firmando el documento {}: {}", originalName, e.getMessage(), e);
                    throw new IllegalArgumentException("No fue posible firmar el documento: " + originalName, e);
                }

                index++;
            }
        }

        return zipBaos.toByteArray();
    }

    private void validarLoteDocumentos(List<MultipartFile> pdfFiles) {
        if (pdfFiles == null || pdfFiles.isEmpty()) {
            throw new IllegalArgumentException("Debe enviar al menos un documento PDF.");
        }

        if (pdfFiles.size() > MAX_DOCUMENTOS) {
            throw new IllegalArgumentException("El lote supera el máximo permitido de " + MAX_DOCUMENTOS + " documentos.");
        }
    }

    private void validarArchivoPdf(MultipartFile pdfFile) {
        if (pdfFile == null || pdfFile.isEmpty()) {
            throw new IllegalArgumentException("Se recibió un documento PDF vacío.");
        }

        String originalFilename = pdfFile.getOriginalFilename();
        if (originalFilename == null || !originalFilename.toLowerCase().endsWith(".pdf")) {
            throw new IllegalArgumentException("El archivo " + Objects.toString(originalFilename, "(sin nombre)") + " no es un PDF válido.");
        }
    }

    private void validarArchivoP12(MultipartFile p12File) {
        if (p12File == null || p12File.isEmpty()) {
            throw new IllegalArgumentException("Debe adjuntar un certificado .p12 válido.");
        }

        String originalFilename = p12File.getOriginalFilename();
        if (originalFilename == null) {
            throw new IllegalArgumentException("El certificado no tiene nombre de archivo.");
        }

        String lowerName = originalFilename.toLowerCase();
        if (!lowerName.endsWith(".p12") && !lowerName.endsWith(".pfx")) {
            throw new IllegalArgumentException("El certificado debe tener extensión .p12 o .pfx.");
        }
    }

    private void validarPassword(String password) {
        if (password == null || password.isBlank()) {
            throw new IllegalArgumentException("La contraseña del certificado es obligatoria.");
        }
    }

    private KeyStore cargarKeyStore(MultipartFile p12File, String password) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream inputStream = p12File.getInputStream()) {
            keyStore.load(inputStream, password.toCharArray());
        }
        return keyStore;
    }

    private SigningMaterial obtenerMaterialFirma(KeyStore keyStore, String password) throws Exception {
        Enumeration<String> aliases = keyStore.aliases();

        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();

            if (!keyStore.isKeyEntry(alias)) {
                continue;
            }

            PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, password.toCharArray());
            Certificate[] chain = keyStore.getCertificateChain(alias);

            if (privateKey != null && chain != null && chain.length > 0) {
                return new SigningMaterial(alias, privateKey, chain);
            }
        }

        throw new IllegalArgumentException("El certificado no contiene una clave privada utilizable.");
    }

    private Rectangle construirRectangulo(Map<String, Object> position) {
        if (position == null) {
            throw new IllegalArgumentException("La posición de la firma es obligatoria.");
        }

        float llx = parseFloat(position, "llx");
        float lly = parseFloat(position, "lly");
        float urx = parseFloat(position, "urx");
        float ury = parseFloat(position, "ury");

        if (urx <= llx || ury <= lly) {
            throw new IllegalArgumentException("Las coordenadas de la firma son inválidas.");
        }

        return new Rectangle(llx, lly, urx - llx, ury - lly);
    }

    private SignaturePlacement resolverUbicacionFirma(PdfDocument pdfDocument, Map<String, Object> position,
                                                      int totalPages, String originalName) {
        if (totalPages <= 0) {
            throw new IllegalArgumentException("El PDF no contiene páginas para firmar.");
        }

        int preferredPage = totalPages;
        Rectangle fallbackRectangle = construirRectangulo(position);

        for (int pageNumber = totalPages; pageNumber >= 1; pageNumber--) {
            String pageText = PdfTextExtractor.getTextFromPage(
                    pdfDocument.getPage(pageNumber),
                    new LocationTextExtractionStrategy()
            );

            if (pageText == null) {
                continue;
            }

            String normalizedText = normalizarTexto(pageText);
            if (!normalizedText.contains("DIOS, PATRIA Y LIBERTAD")
                    && !normalizedText.contains("DIOS PATRIA Y LIBERTAD")) {
                continue;
            }

            Rectangle pageSize = pdfDocument.getPage(pageNumber).getPageSize();
            float pageWidth = pageSize.getWidth();

            float signatureWidth = 170f;
            float signatureHeight = 50f;
            float centeredX = (pageWidth - signatureWidth) / 2f;
            float targetY = Math.max(360f, pageSize.getHeight() * 0.48f);

            Rectangle detectedRectangle = new Rectangle(centeredX, targetY, signatureWidth, signatureHeight);

            LOGGER.info("Ubicación de firma detectada en página {} para {} usando ancla de texto.", pageNumber, originalName);
            return new SignaturePlacement(pageNumber, detectedRectangle);
        }

        LOGGER.warn("No se detectó el ancla 'DIOS, PATRIA Y LIBERTAD' en {}. Se usará la posición por defecto.", originalName);
        return new SignaturePlacement(preferredPage, fallbackRectangle);
    }

    private float parseFloat(Map<String, Object> position, String key) {
        Object value = position.get(key);
        if (value == null) {
            throw new IllegalArgumentException("Falta la coordenada requerida: " + key);
        }

        try {
            return Float.parseFloat(value.toString());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("La coordenada " + key + " no es numérica.", e);
        }
    }

    private String normalizarTexto(String value) {
        return value == null ? "" : value.replace('\r', ' ').replace('\n', ' ').replaceAll("\\s+", " ").trim().toUpperCase();
    }

    private String generarNombreCampoFirma(PdfDocument pdfDocument, int index) {
        return "SignatureAuto_" + index + "_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    }

    private String obtenerNombreOriginal(MultipartFile file, int index) {
        String originalFilename = file.getOriginalFilename();
        if (originalFilename == null || originalFilename.isBlank()) {
            return "documento-" + index + ".pdf";
        }
        return originalFilename;
    }

    private String construirNombreFirmado(String originalName) {
        if (originalName.toLowerCase().endsWith(".pdf")) {
            return originalName.substring(0, originalName.length() - 4) + "-signed.pdf";
        }
        return originalName + "-signed.pdf";
    }

    private record SigningMaterial(String alias, PrivateKey privateKey, Certificate[] chain) {
    }

    private record SignaturePlacement(int pageNumber, Rectangle rectangle) {
    }
}
