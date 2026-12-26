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

package infra.security.saml2.provider.service.authentication;

import org.jspecify.annotations.Nullable;

import java.io.Serial;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.saml2.core.Saml2Error;

/**
 * This exception is thrown for all SAML 2.0 related {@link Authentication} errors.
 *
 * <p>
 * There are a number of scenarios where an error may occur, for example:
 * <ul>
 * <li>The response or assertion request is missing or malformed</li>
 * <li>Missing or invalid subject</li>
 * <li>Missing or invalid signatures</li>
 * <li>The time period validation for the assertion fails</li>
 * <li>One of the assertion conditions was not met</li>
 * <li>Decryption failed</li>
 * <li>Unable to locate a subject identifier, commonly known as username</li>
 * </ul>
 */
public class Saml2AuthenticationException extends AuthenticationException {

  @Serial
  private static final long serialVersionUID = -2996886630890949105L;

  private final Saml2Error error;

  /**
   * Constructs a {@code Saml2AuthenticationException} using the provided parameters.
   *
   * @param error the {@link Saml2Error SAML 2.0 Error}
   */
  public Saml2AuthenticationException(Saml2Error error) {
    this(error, defaultMessage(error.getDescription(), error.getErrorCode()));
  }

  /**
   * Constructs a {@code Saml2AuthenticationException} using the provided parameters.
   *
   * @param error the {@link Saml2Error SAML 2.0 Error}
   * @param cause the root cause
   */
  public Saml2AuthenticationException(Saml2Error error, Throwable cause) {
    this(error, defaultMessage((cause != null) ? cause.getMessage() : error.getDescription(), error.getErrorCode()),
            cause);
  }

  /**
   * Constructs a {@code Saml2AuthenticationException} using the provided parameters.
   *
   * @param error the {@link Saml2Error SAML 2.0 Error}
   * @param message the detail message
   */
  public Saml2AuthenticationException(Saml2Error error, @Nullable String message) {
    super(defaultMessage(message, error.getErrorCode()));
    this.error = error;
  }

  /**
   * Constructs a {@code Saml2AuthenticationException} using the provided parameters.
   *
   * @param error the {@link Saml2Error SAML 2.0 Error}
   * @param message the detail message
   * @param cause the root cause
   */
  public Saml2AuthenticationException(Saml2Error error, @Nullable String message, Throwable cause) {
    super(defaultMessage(message, error.getErrorCode()), cause);
    Assert.notNull(error, "error is required");
    this.error = error;
  }

  private static String defaultMessage(@Nullable String message, String errorCode) {
    return (message != null) ? message : errorCode;
  }

  /**
   * Get the associated {@link Saml2Error}
   *
   * @return the associated {@link Saml2Error}
   */
  public Saml2Error getSaml2Error() {
    return this.error;
  }

  @Override
  public String toString() {
    return "Saml2AuthenticationException{error=%s}".formatted(this.error);
  }

}
