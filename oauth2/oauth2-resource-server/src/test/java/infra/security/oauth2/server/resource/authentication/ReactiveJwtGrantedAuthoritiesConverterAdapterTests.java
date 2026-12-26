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
import java.util.stream.Collectors;

import infra.security.core.GrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.TestJwts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link ReactiveJwtGrantedAuthoritiesConverterAdapter}
 *
 * @author Eric Deandrea
 */
public class ReactiveJwtGrantedAuthoritiesConverterAdapterTests {

  @Test
  public void convertWithGrantedAuthoritiesConverter() {
    Jwt jwt = TestJwts.jwt().claim("scope", "message:read message:write").build();
    Converter<Jwt, Collection<GrantedAuthority>> grantedAuthoritiesConverter = (token) -> Arrays
            .asList(new SimpleGrantedAuthority("blah"));
    Collection<GrantedAuthority> authorities = new ReactiveJwtGrantedAuthoritiesConverterAdapter(
            grantedAuthoritiesConverter)
            .convert(jwt)
            .toStream()
            .collect(Collectors.toList());
    assertThat(authorities).containsExactly(new SimpleGrantedAuthority("blah"));
  }

  @Test
  public void whenConstructingWithInvalidConverter() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new ReactiveJwtGrantedAuthoritiesConverterAdapter(null))
				.withMessage("grantedAuthoritiesConverter is required");
		// @formatter:on
  }

}
