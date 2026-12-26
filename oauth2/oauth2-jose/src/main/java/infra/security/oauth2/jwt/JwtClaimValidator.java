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

package infra.security.oauth2.jwt;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.util.Assert;

import java.util.function.Predicate;

import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2TokenValidator;
import infra.security.oauth2.core.OAuth2TokenValidatorResult;

/**
 * Validates a claim in a {@link Jwt} against a provided
 * {@link java.util.function.Predicate}
 *
 * @author Zeeshan Adnan
 */
public final class JwtClaimValidator<T> implements OAuth2TokenValidator<Jwt> {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final String claim;

  private final Predicate<T> test;

  private final OAuth2Error error;

  /**
   * Constructs a {@link JwtClaimValidator} using the provided parameters
   *
   * @param claim - is the name of the claim in {@link Jwt} to validate.
   * @param test - is the predicate function for the claim to test against.
   */
  public JwtClaimValidator(String claim, Predicate<T> test) {
    Assert.notNull(claim, "claim can not be null");
    Assert.notNull(test, "test can not be null");
    this.claim = claim;
    this.test = test;
    this.error = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "The " + this.claim + " claim is not valid",
            "https://tools.ietf.org/html/rfc6750#section-3.1");
  }

  @Override
  public OAuth2TokenValidatorResult validate(Jwt token) {
    Assert.notNull(token, "token is required");
    T claimValue = token.getClaim(this.claim);
    if (claimValue != null) {
      if (this.test.test(claimValue)) {
        return OAuth2TokenValidatorResult.success();
      }
    }
    this.logger.debug(this.error.getDescription());
    return OAuth2TokenValidatorResult.failure(this.error);
  }

}
