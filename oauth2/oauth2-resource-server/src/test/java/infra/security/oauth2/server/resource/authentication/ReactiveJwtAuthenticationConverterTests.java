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

import java.util.Collection;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.TestJwts;
import reactor.core.publisher.Flux;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link ReactiveJwtAuthenticationConverter}
 *
 * @author Eric Deandrea
 * @author Marcus Kainth
 */
public class ReactiveJwtAuthenticationConverterTests {

  ReactiveJwtAuthenticationConverter jwtAuthenticationConverter = new ReactiveJwtAuthenticationConverter();

  @Test
  public void convertWhenDefaultGrantedAuthoritiesConverterSet() {
    Jwt jwt = TestJwts.jwt().claim("scope", "message:read message:write").build();
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt).block();
    Collection<GrantedAuthority> authorities = authentication.getAuthorities();
    assertThat(authorities).containsExactly(new SimpleGrantedAuthority("SCOPE_message:read"),
            new SimpleGrantedAuthority("SCOPE_message:write"));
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
    Converter<Jwt, Flux<GrantedAuthority>> grantedAuthoritiesConverter = (token) -> Flux
            .just(new SimpleGrantedAuthority("blah"));
    this.jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(grantedAuthoritiesConverter);
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt).block();
    Collection<GrantedAuthority> authorities = authentication.getAuthorities();
    assertThat(authorities).containsExactly(new SimpleGrantedAuthority("blah"));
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
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt).block();
    assertThat(authentication.getName()).isEqualTo("100");
  }

  @Test
  public void convertWhenPrincipalClaimNameSetAndClaimValueIsNotString() {
    this.jwtAuthenticationConverter.setPrincipalClaimName("user_id");
    Jwt jwt = TestJwts.jwt().claim("user_id", 100).build();
    AbstractAuthenticationToken authentication = this.jwtAuthenticationConverter.convert(jwt).block();
    assertThat(authentication.getName()).isEqualTo("100");
  }

}
