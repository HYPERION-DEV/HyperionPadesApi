using System.Security.Cryptography;
using iText.Forms.Form.Element;
using iText.IO.Font.Constants;
using iText.IO.Image;
using iText.Kernel.Font;
using iText.Kernel.Pdf;
using iText.Kernel.Pdf.Annot;
using iText.Kernel.Pdf.Xobject;
using iText.Layout;
using iText.Layout.Borders;
using iText.Layout.Element;
using iText.Layout.Properties;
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
    private const float PaystubMirrorOffsetX = 413f;

    private sealed class EmptyExternalContainer : IExternalSignatureContainer
    {
        public void ModifySigningDictionary(PdfDictionary signDic)
        {
            signDic.Put(PdfName.Filter, PdfName.Adobe_PPKLite);
            signDic.Put(PdfName.SubFilter, new PdfName("ETSI.CAdES.detached"));
        }

        public byte[] Sign(Stream data) => Array.Empty<byte>();
    }

    private sealed class PrebuiltCmsContainer : IExternalSignatureContainer
    {
        private readonly byte[] _cmsBytes;
        public PrebuiltCmsContainer(byte[] cmsBytes) => _cmsBytes = cmsBytes;

        public void ModifySigningDictionary(PdfDictionary signDic) { }
        public byte[] Sign(Stream data) => _cmsBytes;
    }

    private sealed class FixedSignedAttributeTableGenerator : CmsAttributeTableGenerator
    {
        private readonly CmsAttributeTable _table;
        public FixedSignedAttributeTableGenerator(CmsAttributeTable table) => _table = table;

        public CmsAttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters) => _table;
    }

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

    private static ImageData? LoadStampImage(string? stampImageBase64)
    {
        if (!string.IsNullOrWhiteSpace(stampImageBase64))
        {
            try
            {
                var clean = stampImageBase64.Contains("base64,")
                    ? stampImageBase64.Split("base64,")[1]
                    : stampImageBase64;
                return ImageDataFactory.Create(Convert.FromBase64String(clean.Trim()));
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[PADES DEBUG] Error cargando stampImageBase64: {ex.Message}");
            }
        }

        // Fallback: buscar Logo_Transparente.png en assets/ del servidor
        var defaultPath = Path.Combine(AppContext.BaseDirectory, "assets", "Logo_Transparente.png");
        if (File.Exists(defaultPath))
        {
            try
            {
                return ImageDataFactory.Create(File.ReadAllBytes(defaultPath));
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[PADES DEBUG] Error leyendo logo por defecto en {defaultPath}: {ex.Message}");
            }
        }
        else
        {
            Console.WriteLine($"[PADES DEBUG] Logo por defecto no encontrado en: {defaultPath}");
        }

        return null;
    }

    private static Div BuildVisualContent(
        string signatureText,
        PdfFont font,
        float fontSize,
        ImageData? stampImageData,
        float finalWidth,
        float finalHeight)
    {
        float stampColWidth = finalWidth * 0.28f;
        float stampMaxHeight = Math.Max(1f, finalHeight - 4f);
        float textColWidth = finalWidth - stampColWidth;

        var textParagraph = new Paragraph(signatureText)
            .SetFont(font)
            .SetFontSize(fontSize)
            .SetMultipliedLeading(1.0f)
            .SetMargin(0)
            .SetPadding(0);

        var wrapper = new Div()
            .SetWidth(finalWidth)
            .SetHeight(finalHeight)
            .SetMargin(0)
            .SetPadding(0);

        if (stampImageData != null)
        {
            var logoImg = new Image(stampImageData)
                .SetMaxWidth(Math.Max(1f, stampColWidth - 4f))
                .SetMaxHeight(stampMaxHeight)
                .SetAutoScale(true);

            var layoutTable = new Table(UnitValue.CreatePointArray(new[] { stampColWidth, textColWidth }))
                .SetFixedLayout()
                .SetWidth(finalWidth)
                .SetHeight(finalHeight)
                .SetMargin(0)
                .SetBorder(Border.NO_BORDER);

            layoutTable.AddCell(new Cell()
                .Add(logoImg)
                .SetBorder(Border.NO_BORDER)
                .SetVerticalAlignment(VerticalAlignment.MIDDLE)
                .SetHorizontalAlignment(HorizontalAlignment.CENTER)
                .SetPadding(1f));

            layoutTable.AddCell(new Cell()
                .Add(textParagraph)
                .SetBorder(Border.NO_BORDER)
                .SetVerticalAlignment(VerticalAlignment.MIDDLE)
                .SetPaddingLeft(2f)
                .SetPaddingRight(2f)
                .SetPaddingTop(0f)
                .SetPaddingBottom(0f));

            wrapper.Add(layoutTable);
            return wrapper;
        }

        wrapper.Add(textParagraph);
        return wrapper;
    }

    /// <summary>
    /// FASE 1: Prepara el PDF con logo, espejo incremental (si es boleta landscape) y hueco /Contents.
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
        float width = 145f,
        float height = 48f,
        string reason = "Conformidad de Trabajador - Boleta de Pago",
        string location = "Perú",
        string? stampImageBase64 = null)
    {
        byte[] pdfBytes = Convert.FromBase64String(pdfBase64);
        var parser = new X509CertificateParser();
        var signingCert = parser.ReadCertificate(Convert.FromBase64String(signingCertBase64));

        string fieldName = $"SIG_DNIE_{signerDni}_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";

        var nowUtc = DateTime.UtcNow;
        DateTime signingTimeUtc = new(nowUtc.Year, nowUtc.Month, nowUtc.Day, nowUtc.Hour, nowUtc.Minute, nowUtc.Second, DateTimeKind.Utc);
        var peruTime = new DateTimeOffset(signingTimeUtc).ToOffset(TimeSpan.FromHours(-5));
        string formattedDate = peruTime.ToString("dd/MM/yyyy HH:mm:ss'-0500'");

        string signatureText =
            $"Firmado digitalmente por:\n" +
            $"{signerName} ({signerDni})\n" +
            $"Motivo: {reason}\n" +
            $"Fecha: {formattedDate}";

        byte[] preparedPdfBytes;
        using (var inStream = new MemoryStream(pdfBytes))
        using (var outStream = new MemoryStream())
        {
            var reader = new PdfReader(inStream);
            var signer = new PdfSigner(reader, outStream, new StampingProperties().UseAppendMode());

            var pdfDoc = signer.GetDocument();
            int targetPage = Math.Max(1, Math.Min(page, pdfDoc.GetNumberOfPages()));
            var pdfPage = pdfDoc.GetPage(targetPage);
            var pageSize = pdfPage.GetPageSize();

            float finalWidth = width > 0 ? width : 145f;
            float finalHeight = height > 0 ? height : 48f;
            float fontSize = 4.6f;

            var font = PdfFontFactory.CreateFont(StandardFonts.HELVETICA);
            var stampImageData = LoadStampImage(stampImageBase64);

            // Espejo visual incremental en COPIA TRABAJADOR (no toca /Contents -> no invalida firmas previas)
            bool isPaystubLandscape = pageSize.GetWidth() > 750f;
            if (isPaystubLandscape && x < 400f)
            {
                var mirrorRect = new PdfRect(x + PaystubMirrorOffsetX, y, finalWidth, finalHeight);
                var mirrorXObject = new PdfFormXObject(new PdfRect(0, 0, finalWidth, finalHeight));
                var mirrorContent = BuildVisualContent(signatureText, font, fontSize, stampImageData, finalWidth, finalHeight);

                using (var xObjCanvas = new Canvas(mirrorXObject, pdfDoc))
                {
                    xObjCanvas.Add(mirrorContent);
                }

                var stampAnnot = new PdfStampAnnotation(mirrorRect);
                stampAnnot.SetFlags(PdfAnnotation.PRINT | PdfAnnotation.LOCKED);
                stampAnnot.SetNormalAppearance(mirrorXObject.GetPdfObject());
                pdfPage.AddAnnotation(stampAnnot);
            }

            signer.SetFieldName(fieldName);
            signer.SetReason(reason);
            signer.SetLocation(location);
            signer.SetPageRect(new PdfRect(x, y, finalWidth, finalHeight));
            signer.SetPageNumber(targetPage);

            var appearance = new SignatureFieldAppearance(fieldName);
            appearance.SetContent(BuildVisualContent(signatureText, font, fontSize, stampImageData, finalWidth, finalHeight));
            signer.SetSignatureAppearance(appearance);

            signer.SignExternalContainer(new EmptyExternalContainer(), ReservedContainerSize);
            preparedPdfBytes = outStream.ToArray();
        }

        byte[] pdfRangeHash = ComputePdfByteRangeHash(preparedPdfBytes, fieldName);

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
    /// FASE 2: Recibe los 256 bytes firmados por el chip DNIe (NFC/USB) y cierra el PDF PAdES-BASELINE-B.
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

        byte[] pdfRangeHash = ComputePdfByteRangeHash(preparedPdfBytes, fieldName);

        var realFactory = new DeferredRsaSignatureFactory(rawSignature);
        byte[] cmsBytes = BuildCms(pdfRangeHash, signingCert, chain, realFactory);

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
        byte[] certHash = SHA256.HashData(signingCert.GetEncoded());
        var sha256AlgId = new AlgorithmIdentifier(NistObjectIdentifiers.IdSha256);
        var issuerSerial = new IssuerSerial(
            new GeneralNames(new GeneralName(signingCert.IssuerDN)),
            new DerInteger(signingCert.SerialNumber)
        );
        var signingCertV2 = new SigningCertificateV2(new[] { new EssCertIDv2(sha256AlgId, certHash, issuerSerial) });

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

        var attrGen = new FixedSignedAttributeTableGenerator(new CmsAttributeTable(signedAttrsMap));
        var signerInfoGen = new SignerInfoGeneratorBuilder()
            .WithSignedAttributeGenerator(attrGen)
            .Build(signatureFactory, signingCert);

        var cmsGen = new CmsSignedDataGenerator();
        cmsGen.AddSignerInfoGenerator(signerInfoGen);
        cmsGen.AddCertificates(CollectionUtilities.CreateStore(chain));

        var emptyContent = new CmsProcessableByteArray(Array.Empty<byte>());
        CmsSignedData signedData = cmsGen.Generate(emptyContent, false);
        return signedData.GetEncoded();
    }
}