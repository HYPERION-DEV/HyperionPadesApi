using HyperionPadesApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<DeferredPadesService>();

// Permite peticiones desde tu web en Render, dnie-web-test o localhost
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

// Endpoint rápido para verificar en el navegador que el servicio está vivo
app.MapGet("/", () => Results.Ok(new { status = "ok", service = "HyperionPadesApi" }));
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.MapPost("/internal/pades/prepare", (PrepareDto req, DeferredPadesService svc) =>
{
    var res = svc.PreparePdfForMobileSign(
        req.PdfBase64,
        req.SigningCertBase64,
        req.ChainCertsBase64,
        req.SignerName,
        req.SignerDni,
        req.Page ?? 1,
        req.X ?? 28f,
        req.Y ?? 52f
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

// En Render usa la variable PORT; en tu PC sigue usando 5055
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
    float? Y
);

public record AssembleDto(
    string PreparedPdfBase64,
    string FieldName,
    string SigningTimeIso,
    string SigningCertBase64,
    List<string> ChainCertsBase64,
    string RawSignatureBase64
);