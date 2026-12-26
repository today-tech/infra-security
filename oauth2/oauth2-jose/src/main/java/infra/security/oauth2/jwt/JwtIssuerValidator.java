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

import infra.util.Assert;

import java.util.function.Predicate;

import infra.security.oauth2.core.OAuth2TokenValidator;
import infra.security.oauth2.core.OAuth2TokenValidatorResult;

/**
 * Validates the "iss" claim in a {@link Jwt}, that is matches a configured value
 *
 * @author Josh Cummings
 */
public final class JwtIssuerValidator implements OAuth2TokenValidator<Jwt> {

  private final JwtClaimValidator<Object> validator;

  /**
   * Constructs a {@link JwtIssuerValidator} using the provided parameters
   *
   * @param issuer - The issuer that each {@link Jwt} should have.
   */
  public JwtIssuerValidator(String issuer) {
    Assert.notNull(issuer, "issuer is required");

    Predicate<Object> testClaimValue = (claimValue) -> (claimValue != null) && issuer.equals(claimValue.toString());
    this.validator = new JwtClaimValidator<>(JwtClaimNames.ISS, testClaimValue);
  }

  @Override
  public OAuth2TokenValidatorResult validate(Jwt token) {
    Assert.notNull(token, "token is required");
    return this.validator.validate(token);
  }

}
