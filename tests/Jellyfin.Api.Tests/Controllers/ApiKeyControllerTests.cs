using System.Threading.Tasks;
using AutoFixture.Xunit3;
using Jellyfin.Api.Controllers;
using Jellyfin.Api.Models.ApiKeyDtos;
using Jellyfin.Database.Implementations;
using Jellyfin.Server.Implementations.Security;
using MediaBrowser.Controller.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using Xunit;

public class ApiKeyControllerTests
{
    private readonly ApiKeyController _subject;
    private readonly Mock<IAuthenticationManager> _mockAuthenticationManager;

    public ApiKeyControllerTests()
    {
        _mockAuthenticationManager = new();
        _subject = new(_mockAuthenticationManager.Object);
    }

    [Theory]
    [AutoData]
    public async Task RevokeKey_DeletesApiKey(string key)
    {
        var result = await _subject.RevokeKey(key);
        Assert.IsType<NoContentResult>(result);
        _mockAuthenticationManager.Verify(m => m.DeleteApiKey(key));
    }

    [Theory]
    [AutoData]
    public async Task CreateKey_CreatesApiKey(string app)
    {
        _mockAuthenticationManager.Setup(m => m.CreateApiKey(app)).ReturnsAsync(new Mock<AuthenticationInfo>().Object);
        var result = await _subject.CreateKey(app);
        Assert.IsType<ActionResult<AuthenticationInfoDto>>(result);
        _mockAuthenticationManager.Verify(m => m.CreateApiKey(app));
    }
}
