/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.oauth2.client.http;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;

import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.client.ClientHttpResponse;
import infra.http.converter.HttpMessageConverter;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.test.mock.http.MockHttpInputMessage;
import infra.test.mock.http.client.MockClientHttpRequest;
import infra.test.mock.http.client.MockClientHttpResponse;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link OAuth2ErrorResponseErrorHandler}.
 *
 * @author Joe Grandja
 */
public class OAuth2ErrorResponseErrorHandlerTests {

  private OAuth2ErrorResponseErrorHandler errorHandler = new OAuth2ErrorResponseErrorHandler();

  private URI anyURi = URI.create("/any");

  private HttpMethod anyMethod = HttpMethod.GET;

  @Test
  public void handleErrorWhenErrorResponseBodyThenHandled() {
    String errorResponse = """
            {
               "error": "unauthorized_client",
               "error_description": "The client is not authorized"
            }
            """;

    MockClientHttpRequest request = new MockClientHttpRequest(anyMethod, anyURi);
    MockClientHttpResponse response = new MockClientHttpResponse(errorResponse.getBytes(), HttpStatus.BAD_REQUEST);
    assertThatExceptionOfType(OAuth2AuthorizationException.class)
            .isThrownBy(() -> this.errorHandler.handleError(request, response))
            .withMessage("[unauthorized_client] The client is not authorized");
  }

  @Test
  public void handleErrorWhenOAuth2ErrorConverterSetThenCalled() throws IOException {
    HttpMessageConverter<OAuth2Error> oauth2ErrorConverter = mock(HttpMessageConverter.class);
    this.errorHandler.setErrorConverter(oauth2ErrorConverter);
    String errorResponse = """
            {
               "errorCode": "unauthorized_client",
               "errorSummary": "The client is not authorized"
            }
            """;
    MockClientHttpResponse response = new MockClientHttpResponse(errorResponse.getBytes(), HttpStatus.BAD_REQUEST);
    given(oauth2ErrorConverter.read(any(), any()))
            .willReturn(new OAuth2Error("unauthorized_client", "The client is not authorized", null));

    assertThatExceptionOfType(OAuth2AuthorizationException.class)
            .isThrownBy(() -> this.errorHandler.handleError(new MockClientHttpRequest(anyMethod, anyURi), response))
            .withMessage("[unauthorized_client] The client is not authorized");
    verify(oauth2ErrorConverter).read(eq(OAuth2Error.class), eq(response));
  }

  @Test
  public void handleErrorWhenErrorResponseWwwAuthenticateHeaderThenHandled() {
    String wwwAuthenticateHeader = "Bearer realm=\"auth-realm\" error=\"insufficient_scope\" error_description=\"The access token expired\"";
    MockClientHttpResponse response = new MockClientHttpResponse(new byte[0], HttpStatus.BAD_REQUEST);
    response.getHeaders().add(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticateHeader);
    assertThatExceptionOfType(OAuth2AuthorizationException.class)
            .isThrownBy(() -> this.errorHandler.handleError(new MockClientHttpRequest(anyMethod, anyURi), response))
            .withMessage("[insufficient_scope] The access token expired");
  }

  @Test
  public void handleErrorWhenErrorResponseWithInvalidWwwAuthenticateHeaderThenHandled() {
    String invalidWwwAuthenticateHeader = "Unauthorized";
    MockClientHttpResponse response = new MockClientHttpResponse(new byte[0], HttpStatus.BAD_REQUEST);
    response.getHeaders().add(HttpHeaders.WWW_AUTHENTICATE, invalidWwwAuthenticateHeader);
    assertThatExceptionOfType(OAuth2AuthorizationException.class)
            .isThrownBy(() -> this.errorHandler.handleError(new MockClientHttpRequest(anyMethod, anyURi), response))
            .withMessage("[server_error] ");
  }

  @Test
  public void handleErrorWhenErrorResponseWithInvalidStatusCodeThenHandled() {
    CustomMockClientHttpResponse response = new CustomMockClientHttpResponse(596);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.errorHandler.handleError(new MockClientHttpRequest(anyMethod, anyURi), response))
            .withMessage("No matching constant for [596]");
  }

  private static final class CustomMockClientHttpResponse extends MockHttpInputMessage implements ClientHttpResponse {

    private final int statusCode;

    private CustomMockClientHttpResponse(int statusCode) {
      super(new byte[0]);
      this.statusCode = statusCode;
    }

    @Override
    public HttpStatus getStatusCode() {
      return HttpStatus.valueOf(this.statusCode);
    }

    @Override
    public int getRawStatusCode() {
      return 0;
    }

    @Override
    public String getStatusText() {
      return "";
    }

    @Override
    public void close() {

    }

  }

}
