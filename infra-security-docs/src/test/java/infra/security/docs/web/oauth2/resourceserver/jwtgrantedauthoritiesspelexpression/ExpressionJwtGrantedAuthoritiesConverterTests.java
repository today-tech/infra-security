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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.oauth2.resourceserver.jwtgrantedauthoritiesspelexpression;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;

import org.junit.jupiter.api.Test;

import infra.expression.Expression;
import infra.expression.spel.standard.SpelExpressionParser;
import infra.security.core.GrantedAuthority;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.oauth2.server.resource.authentication.ExpressionJwtGrantedAuthoritiesConverter;

import static org.assertj.core.api.Assertions.assertThat;

class ExpressionJwtGrantedAuthoritiesConverterTests {

	@Test
	public void convertWhenTokenHasCustomClaimNameExpressionThenCustomClaimNameAttributeIsTranslatedToAuthorities() {
		// @formatter:off
		Jwt jwt = TestJwts.jwt()
				.claim("nested", Collections.singletonMap("scopes", Arrays.asList("read", "write")))
				.build();
		// @formatter:on
		// tag::spel-expression[]
		SpelExpressionParser parser = new SpelExpressionParser();
		Expression expression = parser.parseExpression("[nested][scopes]");
		ExpressionJwtGrantedAuthoritiesConverter converter = new ExpressionJwtGrantedAuthoritiesConverter(expression);
		Collection<GrantedAuthority> authorities = converter.convert(jwt);
		// end::spel-expression[]
		assertThat(authorities).extracting(GrantedAuthority::getAuthority)
				.containsExactly("SCOPE_read", "SCOPE_write");
	}
}
