using System.Security.Cryptography;
using iText.Forms.Form.Element;
using iText.IO.Font.Constants;
using iText.Kernel.Font;
using iText.Kernel.Pdf;
using iText.Signatures;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Ess;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using CmsAttributeTable = Org.BouncyCastle.Asn1.Cms.AttributeTable;
using PdfRect = iText.Kernel.Geom.Rectangle;

namespace HyperionPadesApi.Services;

public sealed class PrepareSignatureResult
{
    public string PreparedPdfBase64 { get; set; } = string.Empty;
    public string FieldName { get; set; } = string.Empty;
    public string SignedAttributesBase64 { get; set; } = string.Empty;
    public string DigestSha256Base64 { get; set; } = string.Empty;
    public string SigningTimeIso { get; set; } = string.Empty;
}

public sealed class DeferredPadesService
{
    private const int ReservedContainerSize = 16384;

    /// <summary>
    /// Contenedor vacío para Fase 1: reserva el diccionario /Sig y los 16 KB en /Contents
    /// </summary>
    private sealed class EmptyExternalContainer : IExternalSignatureContainer
    {
        public void ModifySigningDictionary(PdfDictionary signDic)
        {
            signDic.Put(PdfName.Filter, PdfName.Adobe_PPKLite);
            signDic.Put(PdfName.SubFilter, new PdfName("ETSI.CAdES.detached"));
        }

        public byte[] Sign(Stream data) => Array.Empty<byte>();
    }

    /// <summary>
    /// Contenedor para Fase 2: inyecta el CmsSignedData ya ensamblado en el hueco reservado
    /// </summary>
    private sealed class PrebuiltCmsContainer : IExternalSignatureContainer
    {
        private readonly byte[] _cmsBytes;
        public PrebuiltCmsContainer(byte[] cmsBytes) => _cmsBytes = cmsBytes;

        public void ModifySigningDictionary(PdfDictionary signDic) { }
        public byte[] Sign(Stream data) => _cmsBytes;
    }

    /// <summary>
    /// Generador de SignedAttributes que preserva intactos nuestros atributos fijos
    /// (evita que BouncyCastle sobrescriba MessageDigest con el hash de emptyContent).
    /// </summary>
    private sealed class FixedSignedAttributeTableGenerator : CmsAttributeTableGenerator
    {
        private readonly CmsAttributeTable _table;
        public FixedSignedAttributeTableGenerator(CmsAttributeTable table) => _table = table;

        public CmsAttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters) => _table;
    }

    /// <summary>
    /// Signer auxiliar de BouncyCastle que captura los bytes exactos de SignedAttributes
    /// durante Prepare y luego inyecta los 256 bytes firmados por el DNIe durante Assemble
    /// </summary>
    private sealed class DeferredRsaSignatureFactory : ISignatureFactory
    {
        private readonly byte[] _fixedSignature;
        private readonly AlgorithmIdentifier _algId =
            new(PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);

        public byte[] CapturedSignedAttributes { get; private set; } = Array.Empty<byte>();

        public DeferredRsaSignatureFactory(byte[]? fixedSignature = null)
        {
            _fixedSignature = fixedSignature ?? new byte[256];
        }

        public object AlgorithmDetails => _algId;

        public IStreamCalculator<IBlockResult> CreateCalculator() =>
            new CapturingCalculator(this, _fixedSignature);

        private sealed class CapturingCalculator : IStreamCalculator<IBlockResult>
        {
            private readonly MemoryStream _buffer = new();
            private readonly DeferredRsaSignatureFactory _owner;
            private readonly byte[] _sig;

            public CapturingCalculator(DeferredRsaSignatureFactory owner, byte[] sig)
            {
                _owner = owner;
                _sig = sig;
            }

            public Stream Stream => _buffer;

            public IBlockResult GetResult()
            {
                _owner.CapturedSignedAttributes = _buffer.ToArray();
                return new SimpleBlockResult(_sig);
            }
        }
    }

    /// <summary>
    /// FASE 1: Prepara el PDF con apariencia visual y hueco /Contents, y calcula los bytes
    /// exactos de SignedAttributes (con ESSCertIDv2 conforme a PAdES-BASELINE-B) que firmará el chip DNIe.
    /// </summary>
    public PrepareSignatureResult PreparePdfForMobileSign(
        string pdfBase64,
        string signingCertBase64,
        List<string> chainCertsBase64,
        string signerName,
        string signerDni,
        int page = 1,
        float x = 28f,
        float y = 52f,
        float width = 185f,
        float height = 46f,
        string reason = "Conformidad de Tareo y Asistencia (Ley N° 27269)",
        string location = "Perú")
    {
        byte[] pdfBytes = Convert.FromBase64String(pdfBase64);
        var parser = new X509CertificateParser();
        var signingCert = parser.ReadCertificate(Convert.FromBase64String(signingCertBase64));

        string fieldName = $"SIG_DNIE_{signerDni}_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";

        // Se mantiene SigningTimeIso por compatibilidad con el DTO del cliente móvil
        var now = DateTime.UtcNow;
        DateTime signingTimeUtc = new(now.Year, now.Month, now.Day, now.Hour, now.Minute, now.Second, DateTimeKind.Utc);

        // 1. Crear PDF con hueco reservado
        byte[] preparedPdfBytes;
        using (var inStream = new MemoryStream(pdfBytes))
        using (var outStream = new MemoryStream())
        {
            var reader = new PdfReader(inStream);
            var signer = new PdfSigner(reader, outStream, new StampingProperties().UseAppendMode());

            int targetPage = Math.Max(1, Math.Min(page, signer.GetDocument().GetNumberOfPages()));
            signer.SetFieldName(fieldName);
            signer.SetReason(reason);
            signer.SetLocation(location);
            signer.SetPageRect(new PdfRect(x, y, width, height));
            signer.SetPageNumber(targetPage);

            var appearance = new SignatureFieldAppearance(fieldName)
                .SetContent(
                    $"FIRMADO DIGITALMENTE CON DNIe\n" +
                    $"Titular: {signerName}\n" +
                    $"DNI: {signerDni}\n" +
                    $"Ley N° 27269 — Documento con Validez Legal"
                );
            appearance.SetFont(PdfFontFactory.CreateFont(StandardFonts.HELVETICA));
            appearance.SetFontSize(6.5f);
            signer.SetSignatureAppearance(appearance);

            signer.SignExternalContainer(new EmptyExternalContainer(), ReservedContainerSize);
            preparedPdfBytes = outStream.ToArray();
        }

        // 2. Calcular el digest real del rango de bytes (/ByteRange) del PDF preparado
        byte[] pdfRangeHash = ComputePdfByteRangeHash(preparedPdfBytes, fieldName);

        // 3. Construir el CMS simulado para extraer exactamente los bytes DER de SignedAttributes
        var captureFactory = new DeferredRsaSignatureFactory();
        BuildCms(pdfRangeHash, signingCert, new List<X509Certificate> { signingCert }, captureFactory);

        byte[] signedAttrsDer = captureFactory.CapturedSignedAttributes;
        byte[] sha256Digest = SHA256.HashData(signedAttrsDer);

        return new PrepareSignatureResult
        {
            PreparedPdfBase64 = Convert.ToBase64String(preparedPdfBytes),
            FieldName = fieldName,
            SignedAttributesBase64 = Convert.ToBase64String(signedAttrsDer),
            DigestSha256Base64 = Convert.ToBase64String(sha256Digest),
            SigningTimeIso = signingTimeUtc.ToString("O")
        };
    }

    /// <summary>
    /// FASE 2: Recibe los 256 bytes firmados por el chip DNIe (NFC) y cierra el PDF PAdES-BASELINE-B.
    /// </summary>
    public string AssembleSignedPdf(
        string preparedPdfBase64,
        string fieldName,
        string signingTimeIso,
        string signingCertBase64,
        List<string> chainCertsBase64,
        string rawSignatureBase64)
    {
        byte[] preparedPdfBytes = Convert.FromBase64String(preparedPdfBase64);
        byte[] rawSignature = Convert.FromBase64String(rawSignatureBase64);

        var parser = new X509CertificateParser();
        var signingCert = parser.ReadCertificate(Convert.FromBase64String(signingCertBase64));
        var chain = chainCertsBase64
            .Select(b64 => parser.ReadCertificate(Convert.FromBase64String(b64)))
            .ToList();

        if (!chain.Any(c => c.SerialNumber.Equals(signingCert.SerialNumber)))
        {
            chain.Insert(0, signingCert);
        }

        // Cargar cadena de confianza RENIEC / ECERNEP desde carpeta certs/
        var extraCertsDir = Path.Combine(AppContext.BaseDirectory, "certs");
        if (Directory.Exists(extraCertsDir))
        {
            foreach (var cerFile in Directory.GetFiles(extraCertsDir, "*.cer"))
            {
                try
                {
                    var caCert = parser.ReadCertificate(File.ReadAllBytes(cerFile));
                    if (!chain.Any(c => c.SerialNumber.Equals(caCert.SerialNumber)))
                    {
                        chain.Add(caCert);
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[PADES DEBUG] Error cargando cert {cerFile}: {ex.Message}");
                }
            }
        }
        Console.WriteLine($"[PADES DEBUG] Total certificados incrustados en CMS: {chain.Count}");

        byte[] pdfRangeHash = ComputePdfByteRangeHash(preparedPdfBytes, fieldName);

        // --- DIAGNÓSTICO MATEMÁTICO ---
        var captureFactory = new DeferredRsaSignatureFactory();
        BuildCms(pdfRangeHash, signingCert, chain, captureFactory);
        byte[] signedAttrsDer = captureFactory.CapturedSignedAttributes;
        byte[] expectedDigest = SHA256.HashData(signedAttrsDer);

        var verifier = SignerUtilities.GetSigner("SHA256withRSA");
        verifier.Init(false, signingCert.GetPublicKey());
        verifier.BlockUpdate(signedAttrsDer, 0, signedAttrsDer.Length);
        bool mathValid = verifier.VerifySignature(rawSignature);

        Console.WriteLine($"[PADES DEBUG] FieldName: {fieldName}");
        Console.WriteLine($"[PADES DEBUG] rawSignature.Length: {rawSignature.Length}");
        Console.WriteLine($"[PADES DEBUG] expectedDigest (SHA256): {Convert.ToHexString(expectedDigest)}");
        Console.WriteLine($"[PADES DEBUG] Firma matemática RSA válida (SHA256withRSA): {mathValid}");
        // ------------------------------

        var realFactory = new DeferredRsaSignatureFactory(rawSignature);
        byte[] cmsBytes = BuildCms(pdfRangeHash, signingCert, chain, realFactory);

        // Usar PdfDocument en modo solo lectura para que SignDeferred no corrompa outStream al cerrar
        using var inStream = new MemoryStream(preparedPdfBytes);
        using var outStream = new MemoryStream();
        using (var pdfDoc = new PdfDocument(new PdfReader(inStream)))
        {
            PdfSigner.SignDeferred(pdfDoc, fieldName, outStream, new PrebuiltCmsContainer(cmsBytes));
        }

        return Convert.ToBase64String(outStream.ToArray());
    }

    private static byte[] ComputePdfByteRangeHash(byte[] preparedPdfBytes, string fieldName)
    {
        using var ms = new MemoryStream(preparedPdfBytes);
        using var pdfDoc = new PdfDocument(new PdfReader(ms));
        var signUtil = new SignatureUtil(pdfDoc);
        var sig = signUtil.GetSignature(fieldName);
        var byteRange = sig.GetByteRange();

        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (int i = 0; i < byteRange.Size(); i += 2)
        {
            int offset = (int)byteRange.GetAsNumber(i).LongValue();
            int length = (int)byteRange.GetAsNumber(i + 1).LongValue();
            sha256.AppendData(preparedPdfBytes, offset, length);
        }
        return sha256.GetHashAndReset();
    }

    private static byte[] BuildCms(
        byte[] externalPdfDigest,
        X509Certificate signingCert,
        List<X509Certificate> chain,
        ISignatureFactory signatureFactory)
    {
        // Atributo ESSCertIDv2 (OID 1.2.840.113549.1.9.16.2.47) conforme a PAdES-BASELINE-B (ETSI EN 319 142-1)
        byte[] certHash = SHA256.HashData(signingCert.GetEncoded());
        var sha256AlgId = new AlgorithmIdentifier(NistObjectIdentifiers.IdSha256); // sin DerNull.Instance
        var issuerSerial = new IssuerSerial(
            new GeneralNames(new GeneralName(signingCert.IssuerDN)),
            new DerInteger(signingCert.SerialNumber)
        );
        var signingCertV2 = new SigningCertificateV2(new[] { new EssCertIDv2(sha256AlgId, certHash, issuerSerial) });

        // En PAdES-BASELINE-B NO se incluye Pkcs9AtSigningTime en SignedAttributes (la fecha va en /M del diccionario PDF)
        var signedAttrsMap = new Dictionary<DerObjectIdentifier, object>
        {
            {
                PkcsObjectIdentifiers.Pkcs9AtContentType,
                new Attribute(PkcsObjectIdentifiers.Pkcs9AtContentType, new DerSet(PkcsObjectIdentifiers.Data))
            },
            {
                PkcsObjectIdentifiers.Pkcs9AtMessageDigest,
                new Attribute(PkcsObjectIdentifiers.Pkcs9AtMessageDigest, new DerSet(new DerOctetString(externalPdfDigest)))
            },
            {
                PkcsObjectIdentifiers.IdAASigningCertificateV2,
                new Attribute(PkcsObjectIdentifiers.IdAASigningCertificateV2, new DerSet(signingCertV2))
            }
        };

        // Usar FixedSignedAttributeTableGenerator para que BouncyCastle NO sobrescriba MessageDigest
        var attrGen = new FixedSignedAttributeTableGenerator(new CmsAttributeTable(signedAttrsMap));
        var signerInfoGen = new SignerInfoGeneratorBuilder()
            .WithSignedAttributeGenerator(attrGen)
            .Build(signatureFactory, signingCert);

        var cmsGen = new CmsSignedDataGenerator();
        cmsGen.AddSignerInfoGenerator(signerInfoGen);
        cmsGen.AddCertificates(CollectionUtilities.CreateStore(chain));

        // Sin contenido embebido (detached): nuestro MessageDigest ya corresponde al /ByteRange del PDF
        var emptyContent = new CmsProcessableByteArray(Array.Empty<byte>());
        CmsSignedData signedData = cmsGen.Generate(emptyContent, false);
        return signedData.GetEncoded();
    }
}