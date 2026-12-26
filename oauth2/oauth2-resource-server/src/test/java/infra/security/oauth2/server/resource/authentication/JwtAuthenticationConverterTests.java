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

package infra.security.oauth2.server.resource.authentication;

import org.junit.jupiter.api.Test;
import infra.core.conversion.Converter;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.SecurityAssertions;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.TestJwts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link JwtAuthenticationConverter}
 *
 * @author Josh Cummings
 * @author Evgeniy Cheban
 * @author Olivier Antoine
 */
public class JwtAuthenticationConverterTests {

  JwtAuthenticationConverter jwtAuthenticationConverter = new JwtAuthenticationConverter();

  @Test
  public void convertWhenDefaultGrantedAuthoritiesConverterSet() {
    Jwt jwt = TestJwts.jwt().claim("scope", "message:read message:write").build();
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt);
    SecurityAssertions.assertThat(authentication).hasAuthorities("SCOPE_message:read", "SCOPE_message:write");
  }

  @Test
  public void whenSettingNullGrantedAuthoritiesConverter() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(null))
            .withMessage("jwtGrantedAuthoritiesConverter is required");
  }

  @Test
  public void convertWithOverriddenGrantedAuthoritiesConverter() {
    Jwt jwt = TestJwts.jwt().claim("scope", "message:read message:write").build();
    Converter<Jwt, Collection<GrantedAuthority>> grantedAuthoritiesConverter = (token) -> Arrays
            .asList(new SimpleGrantedAuthority("blah"));
    this.jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(grantedAuthoritiesConverter);
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt);
    SecurityAssertions.assertThat(authentication).hasAuthority("blah");
  }

  @Test
  public void whenSettingNullPrincipalClaimName() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.jwtAuthenticationConverter.setPrincipalClaimName(null))
				.withMessage("principalClaimName cannot be empty");
		// @formatter:on
  }

  @Test
  public void whenSettingEmptyPrincipalClaimName() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.jwtAuthenticationConverter.setPrincipalClaimName(""))
				.withMessage("principalClaimName cannot be empty");
		// @formatter:on
  }

  @Test
  public void whenSettingBlankPrincipalClaimName() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.jwtAuthenticationConverter.setPrincipalClaimName(" "))
				.withMessage("principalClaimName cannot be empty");
		// @formatter:on
  }

  @Test
  public void convertWhenPrincipalClaimNameSet() {
    this.jwtAuthenticationConverter.setPrincipalClaimName("user_id");
    Jwt jwt = TestJwts.jwt().claim("user_id", "100").build();
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt);
    assertThat(authentication.getName()).isEqualTo("100");
  }

  @Test
  public void convertWhenPrincipalClaimNameSetAndClaimValueIsNotString() {
    this.jwtAuthenticationConverter.setPrincipalClaimName("user_id");
    Jwt jwt = TestJwts.jwt().claim("user_id", 100).build();
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt);
    assertThat(authentication.getName()).isEqualTo("100");
  }

  @Test
  public void convertWhenDefaultsThenIssuesFactor() {
    Jwt jwt = TestJwts.jwt().build();
    Authentication result = this.jwtAuthenticationConverter.convert(jwt);
    SecurityAssertions.assertThat(result).hasAuthority(FactorGrantedAuthority.BEARER_AUTHORITY);
  }

  @Test
  public void whenSettingNullJwtPrincipalConverter() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.jwtAuthenticationConverter.setJwtPrincipalConverter(null))
            .withMessage("jwtPrincipalConverter is required");
  }

  @Test
  public void convertWhenJwtPrincipalConverterSetThenCustomPrincipalUsed() {
    OAuth2AuthenticatedPrincipal customPrincipal = new DefaultOAuth2AuthenticatedPrincipal("custom-name",
            Map.of("sub", "custom-name"), List.of());
    this.jwtAuthenticationConverter.setJwtPrincipalConverter((jwt) -> customPrincipal);
    Jwt jwt = TestJwts.jwt().build();
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt);
    assertThat(authentication.getName()).isEqualTo("custom-name");
  }

}
