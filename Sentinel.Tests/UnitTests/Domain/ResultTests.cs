using FluentAssertions;
using Sentinel.Domain.Common;
using Xunit;

namespace Sentinel.Tests.UnitTests.Domain;

public class ResultTests
{
    [Fact]
    public void SuccessResult_ShouldHaveIsSuccessTrue()
    {
        var result = Result.Success();

        result.IsSuccess.Should().BeTrue();
        result.IsFailure.Should().BeFalse();
        result.ErrorMessage.Should().BeNull();
    }

    [Fact]
    public void FailureResult_ShouldHaveIsFailureTrueAndContainErrorMessage()
    {
        var errorMessage = "Invalid operation occurred";
        var errorCode = "ERR_INVALID_OP";

        var result = Result.Failure(errorMessage, errorCode);

        result.IsSuccess.Should().BeFalse();
        result.IsFailure.Should().BeTrue();
        result.ErrorMessage.Should().Be(errorMessage);
        result.ErrorCode.Should().Be(errorCode);
    }

    [Fact]
    public void GenericResult_WhenSuccess_ShouldContainValue()
    {
        var value = "test-token-payload";

        var result = Result<string>.Success(value);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().Be(value);
    }
}
