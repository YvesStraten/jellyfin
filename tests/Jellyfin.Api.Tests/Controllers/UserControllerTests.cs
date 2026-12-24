using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading.Tasks;
using AutoFixture.Xunit3;
using Jellyfin.Api.Constants;
using Jellyfin.Api.Controllers;
using Jellyfin.Api.Helpers;
using Jellyfin.Api.Results;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using MediaBrowser.Common.Extensions;
using MediaBrowser.Common.Net;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Devices;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Net;
using MediaBrowser.Controller.Playlists;
using MediaBrowser.Controller.QuickConnect;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Dto;
using MediaBrowser.Model.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Moq;
using Nikse.SubtitleEdit.Core.Common;
using SQLitePCL;
using Xunit;

namespace Jellyfin.Api.Tests.Controllers;

public class UserControllerTests
{
    private readonly UserController _subject;
    private readonly Mock<IUserManager> _mockUserManager;
    private readonly Mock<ISessionManager> _mockSessionManager;
    private readonly Mock<INetworkManager> _mockNetworkManager;
    private readonly Mock<IDeviceManager> _mockDeviceManager;
    private readonly Mock<IAuthorizationContext> _mockAuthorizationContext;
    private readonly Mock<IServerConfigurationManager> _mockServerConfigurationManager;
    private readonly Mock<ILogger<UserController>> _mockLogger;
    private readonly Mock<IQuickConnect> _mockQuickConnect;
    private readonly Mock<IPlaylistManager> _mockPlaylistManager;

    public UserControllerTests()
    {
        _mockUserManager = new Mock<IUserManager>();
        _mockSessionManager = new Mock<ISessionManager>();
        _mockNetworkManager = new Mock<INetworkManager>();
        _mockDeviceManager = new Mock<IDeviceManager>();
        _mockAuthorizationContext = new Mock<IAuthorizationContext>();
        _mockServerConfigurationManager = new Mock<IServerConfigurationManager>();
        _mockLogger = new Mock<ILogger<UserController>>();
        _mockQuickConnect = new Mock<IQuickConnect>();
        _mockPlaylistManager = new Mock<IPlaylistManager>();

        _subject = new UserController(
            _mockUserManager.Object,
            _mockSessionManager.Object,
            _mockNetworkManager.Object,
            _mockDeviceManager.Object,
            _mockAuthorizationContext.Object,
            _mockServerConfigurationManager.Object,
            _mockLogger.Object,
            _mockQuickConnect.Object,
            _mockPlaylistManager.Object);
    }

    [Theory]
    [AutoData]
    public async Task UpdateUserPolicy_WhenUserNotFound_ReturnsNotFound(Guid userId, UserPolicy userPolicy)
    {
        User? nullUser = null;
        _mockUserManager.
            Setup(m => m.GetUserById(userId))
            .Returns(nullUser);

        Assert.IsType<NotFoundResult>(await _subject.UpdateUserPolicy(userId, userPolicy));
    }

    [Theory]
    [InlineAutoData(null)]
    [InlineAutoData("")]
    [InlineAutoData("   ")]
    public void UpdateUserPolicy_WhenPasswordResetProviderIdNotSupplied_ReturnsBadRequest(string? passwordResetProviderId)
    {
        var userPolicy = new UserPolicy
        {
            PasswordResetProviderId = passwordResetProviderId,
            AuthenticationProviderId = "AuthenticationProviderId"
        };

        Assert.Contains(
            Validate(userPolicy), v =>
                v.MemberNames.Contains("PasswordResetProviderId") &&
                v.ErrorMessage is not null &&
                v.ErrorMessage.Contains("required", StringComparison.CurrentCultureIgnoreCase));
    }

    [Theory]
    [InlineAutoData(null)]
    [InlineAutoData("")]
    [InlineAutoData("   ")]
    public void UpdateUserPolicy_WhenAuthenticationProviderIdNotSupplied_ReturnsBadRequest(string? authenticationProviderId)
    {
        var userPolicy = new UserPolicy
        {
            AuthenticationProviderId = authenticationProviderId,
            PasswordResetProviderId = "PasswordResetProviderId"
        };

        Assert.Contains(Validate(userPolicy), v =>
            v.MemberNames.Contains("AuthenticationProviderId") &&
            v.ErrorMessage is not null &&
            v.ErrorMessage.Contains("required", StringComparison.CurrentCultureIgnoreCase));
    }

    [Theory]
    [AutoData]
    public async Task UpdateUserPassword_WhenNotResetAndCannotAuth_ReturnsForbidden(Guid userId)
    {
        List<Claim> claims = [
            new Claim(ClaimTypes.Role, UserRoles.Administrator),
            new Claim(InternalClaimTypes.UserId, userId.ToString())
        ];

        var httpContext = new DefaultHttpContext()
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"))
        };

        _subject.ControllerContext = new ControllerContext()
        {
            HttpContext = httpContext
        };

        var user = new User("test", "test", "test")
        {
            EnableUserPreferenceAccess = true
        };

        // Assert.True(RequestHelpers.AssertCanUpdateUser(httpContext.User, user, true));

        _mockUserManager.Setup(m => m.GetUserById(userId)).Returns(user);
        _mockUserManager.Setup(m => m.AuthenticateUser(user.Username, "wrong", "127.0.0.1", false))
        .ReturnsAsync((User?)null);

        var result = await _subject.UpdateUserPassword(
            userId,
            new Models.UserDtos.UpdateUserPassword()
            {
            });

        var status = Assert.IsType<ObjectResult>(
            result);
        Assert.Equal(StatusCodes.Status403Forbidden, status.StatusCode);
        Assert.Equal("Invalid user or password entered.", status.Value?.ToString());
    }

    [Theory]
    [AutoData]
    public async Task UpdateUserPassword_WhenUserNotFound_ReturnsNotFound(Guid userId)
    {
        _mockUserManager.Setup(m => m.GetUserById(userId)).Returns((User?)null);
        var result = await _subject.UpdateUserPassword(userId, new Models.UserDtos.UpdateUserPassword());

        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task UpdateUserPassword_WhenResetPassword_Resets()
    {
        User user = new User("name", "test", "test")
        {
            EnableUserPreferenceAccess = true,
            Password = "test"
        };

        List<Claim> claims = [
            new Claim(ClaimTypes.Role, UserRoles.Administrator),
            new Claim(InternalClaimTypes.UserId, user.Id.ToString())
        ];

        var httpContext = new DefaultHttpContext()
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"))
        };

        _subject.ControllerContext = new ControllerContext()
        {
            HttpContext = httpContext
        };

        _mockUserManager.Setup(m => m.GetUserById(user.Id)).Returns(user);

        var result = await _subject.UpdateUserPassword(user.Id, new Models.UserDtos.UpdateUserPassword()
        {
            ResetPassword = true,
            CurrentPw = "test",
            NewPw = "newTest"
        });

        Assert.IsType<NoContentResult>(result);
    }

    [Fact]
    public async Task UpdateUserPassword_RevokesUserTokens()
    {
        var user = new User("test", "test", "test")
        {
            EnableUserPreferenceAccess = true
        };

        List<Claim> claims = [
            new Claim(ClaimTypes.Role, UserRoles.Administrator),
            new Claim(InternalClaimTypes.UserId, user.Id.ToString()),
            new Claim(InternalClaimTypes.Token, "testToken")
        ];

        var httpContext = new DefaultHttpContext()
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"))
        };

        _subject.ControllerContext = new ControllerContext()
        {
            HttpContext = httpContext
        };
        _mockUserManager.Setup(m => m.GetUserById(user.Id)).Returns(user);
        _mockUserManager.Setup(m => m.AuthenticateUser(user.Username, string.Empty, httpContext.GetNormalizedRemoteIP().ToString(), false))
        .ReturnsAsync(user);

        var result = await _subject.UpdateUserPassword(
            user.Id,
            new Models.UserDtos.UpdateUserPassword()
            {
            });

        _mockSessionManager.Verify(m => m.RevokeUserTokens(user.Id, "testToken"));

        Assert.IsType<NoContentResult>(
            result);
    }

    [Fact]
    public async Task DeleteUser_WhenUserNotFound_ReturnsNotFound()
    {
        User user = new(
            "Test", "TestProvider", "TestProvider"
        );

        _mockUserManager.Setup(m => m.GetUserById(user.Id)).Returns((User?)null);
        var result = await _subject.DeleteUser(user.Id);
        Assert.IsType<NotFoundResult>(result);
    }

    [Fact]
    public async Task DeleteUser_DeletesUserAndTokens()
    {
        User user = new(
            "Test", "TestProvider", "TestProvider"
        );

        _mockUserManager.Setup(m => m.GetUserById(user.Id)).Returns(user);

        var result = await _subject.DeleteUser(user.Id);

        _mockSessionManager.Verify(m => m.RevokeUserTokens(user.Id, null));
        _mockPlaylistManager.Verify(m => m.RemovePlaylistsAsync(user.Id));
        _mockUserManager.Verify(m => m.DeleteUserAsync(user.Id));
        Assert.IsType<NoContentResult>(result);
    }

    private List<ValidationResult> Validate(object model)
    {
        var result = new List<ValidationResult>();
        var context = new ValidationContext(model, null, null);
        Validator.TryValidateObject(model, context, result, true);

        return result;
    }
}
