package ec.militar.firmaecbackend.controller;

import ec.militar.firmaecbackend.service.FirmaService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = {"http://localhost:5173", "http://localhost:5174"})
public class SignController {

    private static final Logger LOGGER = LoggerFactory.getLogger(SignController.class);
    private static final int MAX_DOCUMENTOS = 150;

    private final FirmaService firmaService;

    public SignController(FirmaService firmaService) {
        this.firmaService = firmaService;
    }

    @PostMapping("/cert/verify")
    public ResponseEntity<Map<String, Object>> verifyCertificate(
            @RequestParam("p12") MultipartFile p12,
            @RequestParam("password") String password) {

        Map<String, Object> response = new HashMap<>();

        try {
            boolean valid = firmaService.validarCertificado(p12, password);
            response.put("valid", valid);

            if (valid) {
                response.put("message", "Certificado válido.");
                return ResponseEntity.ok(response);
            }

            response.put("message", "No fue posible validar el certificado. Verifique el archivo y la contraseña.");
            return ResponseEntity.badRequest().body(response);
        } catch (IllegalArgumentException e) {
            LOGGER.warn("Validación de certificado rechazada: {}", e.getMessage());
            response.put("valid", false);
            response.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(response);
        } catch (Exception e) {
            LOGGER.error("Error inesperado validando certificado", e);
            response.put("valid", false);
            response.put("message", "Ocurrió un error interno al validar el certificado.");
            return ResponseEntity.internalServerError().body(response);
        }
    }

    @PostMapping("/sign/bulk")
    public ResponseEntity<?> signBulk(
            @RequestParam("files") List<MultipartFile> files,
            @RequestParam("p12") MultipartFile p12,
            @RequestParam("password") String password) {

        try {
            validarCantidadDocumentos(files);

            Map<String, Object> position = obtenerPosicionPorDefecto();

            byte[] zipFirmado = firmaService.firmarPack(files, p12, password, position);

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            headers.setContentDisposition(ContentDisposition.attachment().filename("documentos-firmados.zip").build());

            return ResponseEntity.ok()
                    .headers(headers)
                    .body(zipFirmado);

        } catch (IllegalArgumentException e) {
            LOGGER.warn("Solicitud de firma rechazada: {}", e.getMessage());
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "message", e.getMessage()
            ));
        } catch (Exception e) {
            LOGGER.error("Error interno durante la firma masiva", e);
            return ResponseEntity.internalServerError().body(Map.of(
                    "success", false,
                    "message", "Ocurrió un error interno al procesar la firma masiva."
            ));
        }
    }

    private void validarCantidadDocumentos(List<MultipartFile> files) {
        if (files == null || files.isEmpty()) {
            throw new IllegalArgumentException("Debe adjuntar al menos un documento PDF.");
        }

        if (files.size() > MAX_DOCUMENTOS) {
            throw new IllegalArgumentException("Solo se permiten hasta " + MAX_DOCUMENTOS + " documentos por lote.");
        }
    }

    private Map<String, Object> obtenerPosicionPorDefecto() {
        Map<String, Object> position = new HashMap<>();
        position.put("pagina", 1);
        position.put("llx", 220);
        position.put("lly", 105);
        position.put("urx", 392);
        position.put("ury", 155);
        return position;
    }
}
