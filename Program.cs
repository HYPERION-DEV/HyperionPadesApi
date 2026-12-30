using HyperionPadesApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<DeferredPadesService>();

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});

var app = builder.Build();

app.UseCors();

app.MapGet("/", () => Results.Ok(new { status = "ok", service = "HyperionPadesApi" }));
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.MapPost("/internal/pades/prepare", (PrepareDto req, DeferredPadesService svc) =>
{
    var reason = string.IsNullOrWhiteSpace(req.Reason)
        ? "Conformidad de Trabajador - Boleta de Pago"
        : req.Reason;

    bool isWorker = reason.Contains("Trabajador", StringComparison.OrdinalIgnoreCase);
    bool isBoss   = reason.Contains("Jefe", StringComparison.OrdinalIgnoreCase);

    // Coordenadas exactas de PAYSTUB_SIGNATURE_BOXES (src/lib/pdf-generator.ts)
    //   - EMPLOYEE: x = 142, y = 132 (espejo en COPIA TRABAJADOR: 142 + 413 = 555)
    //   - HR:       x = 22,  y = 54  (espejo: 435)
    //   - BOSS:     x = 262, y = 54  (espejo: 675)
    float targetX = isWorker ? 142f : isBoss ? 262f : (req.X ?? 22f);
    float targetY = isWorker ? 132f : isBoss ? 54f  : (req.Y ?? 54f);
    float targetWidth  = req.Width  ?? 145f;
    float targetHeight = req.Height ?? 48f;

    var res = svc.PreparePdfForMobileSign(
        req.PdfBase64,
        req.SigningCertBase64,
        req.ChainCertsBase64,
        req.SignerName,
        req.SignerDni,
        req.Page ?? 1,
        targetX,
        targetY,
        targetWidth,
        targetHeight,
        reason,
        string.IsNullOrWhiteSpace(req.Location) ? "Perú" : req.Location,
        req.StampImageBase64
    );
    return Results.Ok(res);
});

app.MapPost("/internal/pades/assemble", (AssembleDto req, DeferredPadesService svc) =>
{
    var signedPdfBase64 = svc.AssembleSignedPdf(
        req.PreparedPdfBase64,
        req.FieldName,
        req.SigningTimeIso,
        req.SigningCertBase64,
        req.ChainCertsBase64,
        req.RawSignatureBase64
    );
    return Results.Ok(new { signedPdfBase64 });
});

var port = Environment.GetEnvironmentVariable("PORT") ?? "5055";
app.Run($"http://0.0.0.0:{port}");

public record PrepareDto(
    string PdfBase64,
    string SigningCertBase64,
    List<string> ChainCertsBase64,
    string SignerName,
    string SignerDni,
    int? Page,
    float? X,
    float? Y,
    float? Width = null,
    float? Height = null,
    string? Reason = null,
    string? Location = null,
    string? StampImageBase64 = null
);

public record AssembleDto(
    string PreparedPdfBase64,
    string FieldName,
    string SigningTimeIso,
    string SigningCertBase64,
    List<string> ChainCertsBase64,
    string RawSignatureBase64
);