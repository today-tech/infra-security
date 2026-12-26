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

import com.nimbusds.oauth2.sdk.token.BearerTokenError;

import org.jspecify.annotations.Nullable;

import java.io.IOException;

import infra.http.HttpHeaders;
import infra.http.HttpRequest;
import infra.http.HttpStatus;
import infra.http.client.ClientHttpResponse;
import infra.http.converter.HttpMessageConverter;
import infra.restclient.DefaultResponseErrorHandler;
import infra.restclient.ResponseErrorHandler;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.util.Assert;
import infra.util.StringUtils;

/**
 * A {@link ResponseErrorHandler} that handles an {@link OAuth2Error OAuth 2.0 Error}.
 *
 * @author Joe Grandja
 * @see ResponseErrorHandler
 * @see OAuth2Error
 */
public class OAuth2ErrorResponseErrorHandler implements ResponseErrorHandler {

  private HttpMessageConverter<OAuth2Error> oauth2ErrorConverter = new OAuth2ErrorHttpMessageConverter();

  private final ResponseErrorHandler defaultErrorHandler = new DefaultResponseErrorHandler();

  @Override
  public boolean hasError(ClientHttpResponse response) throws IOException {
    return this.defaultErrorHandler.hasError(response);
  }

  @Override
  public void handleError(HttpRequest request, ClientHttpResponse response) throws IOException {
    if (HttpStatus.BAD_REQUEST.value() != response.getStatusCode().value()) {
      this.defaultErrorHandler.handleError(request, response);
    }
    // A Bearer Token Error may be in the WWW-Authenticate response header
    // See https://tools.ietf.org/html/rfc6750#section-3
    OAuth2Error oauth2Error = this.readErrorFromWwwAuthenticate(response.getHeaders());
    if (oauth2Error == null) {
      oauth2Error = this.oauth2ErrorConverter.read(OAuth2Error.class, response);
    }
    throw new OAuth2AuthorizationException(oauth2Error);
  }

  private @Nullable OAuth2Error readErrorFromWwwAuthenticate(HttpHeaders headers) {
    String wwwAuthenticateHeader = headers.getFirst(HttpHeaders.WWW_AUTHENTICATE);
    if (!StringUtils.hasText(wwwAuthenticateHeader)) {
      return null;
    }
    BearerTokenError bearerTokenError = getBearerToken(wwwAuthenticateHeader);
    if (bearerTokenError == null) {
      return new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR, null, null);
    }
    String errorCode = (bearerTokenError.getCode() != null) ? bearerTokenError.getCode()
            : OAuth2ErrorCodes.SERVER_ERROR;
    String errorDescription = bearerTokenError.getDescription();
    String errorUri = (bearerTokenError.getURI() != null) ? bearerTokenError.getURI().toString() : null;
    return new OAuth2Error(errorCode, errorDescription, errorUri);
  }

  private @Nullable BearerTokenError getBearerToken(String wwwAuthenticateHeader) {
    try {
      return BearerTokenError.parse(wwwAuthenticateHeader);
    }
    catch (Exception ex) {
      return null;
    }
  }

  /**
   * Sets the {@link HttpMessageConverter} for an OAuth 2.0 Error.
   *
   * @param oauth2ErrorConverter A {@link HttpMessageConverter} for an
   * {@link OAuth2Error OAuth 2.0 Error}.
   */
  public final void setErrorConverter(HttpMessageConverter<OAuth2Error> oauth2ErrorConverter) {
    Assert.notNull(oauth2ErrorConverter, "oauth2ErrorConverter is required");
    this.oauth2ErrorConverter = oauth2ErrorConverter;
  }

}
