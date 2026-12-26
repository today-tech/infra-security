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

package infra.security.web.aot.hint;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.aot.hint.MemberCategory;
import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.aot.hint.TypeReference;
import infra.aot.hint.predicate.RuntimeHintsPredicates;
import infra.security.web.access.expression.WebSecurityExpressionRoot;
import infra.util.ClassUtils;
import infra.util.InfraStrategies;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link WebMvcSecurityRuntimeHints}
 *
 * @author Marcus Da Coregio
 */
class WebMvcSecurityRuntimeHintsTests {

  private final RuntimeHints hints = new RuntimeHints();

  @BeforeEach
  void setup() {
    InfraStrategies.forResourceLocation("META-INF/config/aot.factories")
            .load(RuntimeHintsRegistrar.class)
            .forEach((registrar) -> registrar.registerHints(this.hints, ClassUtils.getDefaultClassLoader()));
  }

  @Test
  void webSecurityExpressionRootHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(WebSecurityExpressionRoot.class)
            .withMemberCategories(MemberCategory.INVOKE_DECLARED_METHODS, MemberCategory.ACCESS_DECLARED_FIELDS))
            .accepts(this.hints);
  }

  @Test
  void supplierCsrfTokenHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(TypeReference
                    .of("infra.security.web.csrf.CsrfTokenRequestAttributeHandler$SupplierCsrfToken"))
            .withMemberCategories(MemberCategory.INVOKE_DECLARED_METHODS)).accepts(this.hints);
  }

  @Test
  void cssHasHints() {
    assertThat(RuntimeHintsPredicates.resource().forResource("infra/security/default-ui.css"))
            .accepts(this.hints);
  }

  @Test
  void webauthnJavascriptHasHints() {
    assertThat(RuntimeHintsPredicates.resource()
            .forResource("infra/security/infra-security-webauthn.js")).accepts(this.hints);
  }

}
