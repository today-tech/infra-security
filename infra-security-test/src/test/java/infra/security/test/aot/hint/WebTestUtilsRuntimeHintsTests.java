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

package infra.security.test.aot.hint;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.aot.hint.MemberCategory;
import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.aot.hint.TypeReference;
import infra.aot.hint.predicate.RuntimeHintsPredicates;
import infra.util.InfraStrategies;
import infra.security.web.FilterChainProxy;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.csrf.CsrfFilter;
import infra.util.ClassUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link WebTestUtilsRuntimeHints}.
 *
 * @author Marcus da Coregio
 */
class WebTestUtilsRuntimeHintsTests {

  private final RuntimeHints hints = new RuntimeHints();

  @BeforeEach
  void setup() {
    InfraStrategies.forResourceLocation("META-INF/config/aot.factories")
            .load(RuntimeHintsRegistrar.class)
            .forEach((registrar) -> registrar.registerHints(this.hints, ClassUtils.getDefaultClassLoader()));
  }

  @Test
  void filterChainProxyHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(FilterChainProxy.class)
            .withMemberCategories(MemberCategory.INVOKE_DECLARED_METHODS)).accepts(this.hints);
  }

  @Test
  void compositeFilterChainProxyHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(TypeReference
                    .of("infra.security.config.annotation.web.configuration.WebMvcSecurityConfiguration$CompositeFilterChainProxy"))
            .withMemberCategory(MemberCategory.INVOKE_DECLARED_METHODS)).accepts(this.hints);
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(TypeReference
                    .of("infra.security.config.annotation.web.configuration.WebSecurityConfiguration$CompositeFilterChainProxy"))
            .withMemberCategory(MemberCategory.INVOKE_DECLARED_METHODS)).accepts(this.hints);
  }

  @Test
  void csrfFilterHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(CsrfFilter.class)
            .withMemberCategories(MemberCategory.ACCESS_DECLARED_FIELDS)).accepts(this.hints);
  }

  @Test
  void securityContextHolderFilterHasHints() {
    assertThat(RuntimeHintsPredicates.reflection()
            .onType(SecurityContextHolderFilter.class)
            .withMemberCategories(MemberCategory.ACCESS_DECLARED_FIELDS)).accepts(this.hints);
  }

}
