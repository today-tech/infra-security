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

package infra.security.oauth2.server.authorization.web.authentication;

import java.io.IOException;

import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.web.ServerHttpExchange;

/**
 * An implementation of an {@link AuthenticationFailureHandler} used for handling an
 * {@link OAuth2AuthenticationException} and returning the {@link OAuth2Error OAuth 2.0
 * Error Response}.
 *
 * @author Dmitriy Dubson
 * @see AuthenticationFailureHandler
 * @see OAuth2ErrorHttpMessageConverter
 */
public final class OAuth2ErrorAuthenticationFailureHandler implements AuthenticationFailureHandler {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private HttpMessageConverter<OAuth2Error> errorResponseConverter = new OAuth2ErrorHttpMessageConverter();

  @Override
  public void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException authenticationException) throws IOException {
    request.setStatus(HttpStatus.BAD_REQUEST);

    if (authenticationException instanceof OAuth2AuthenticationException oauth2AuthenticationException) {
      OAuth2Error error = oauth2AuthenticationException.getError();
      this.errorResponseConverter.write(error, null, request.asHttpOutputMessage());
    }
    else {
      if (this.logger.isWarnEnabled()) {
        this.logger.warn(AuthenticationException.class.getSimpleName() + " must be of type "
                + OAuth2AuthenticationException.class.getName() + " but was "
                + authenticationException.getClass().getName());
      }
    }
  }

  /**
   * Sets the {@link HttpMessageConverter} used for converting an {@link OAuth2Error} to
   * an HTTP response.
   *
   * @param errorResponseConverter the {@link HttpMessageConverter} used for converting
   * an {@link OAuth2Error} to an HTTP response
   */
  public void setErrorResponseConverter(HttpMessageConverter<OAuth2Error> errorResponseConverter) {
    Assert.notNull(errorResponseConverter, "errorResponseConverter is required");
    this.errorResponseConverter = errorResponseConverter;
  }

}
