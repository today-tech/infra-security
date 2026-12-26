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

package infra.security.core.parameters;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import infra.core.DefaultParameterNameDiscoverer;
import infra.core.ParameterNameDiscoverer;
import infra.core.ReflectiveParameterNameDiscoverer;
import infra.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
@SuppressWarnings("unchecked")
public class DefaultSecurityParameterNameDiscovererTests {

  private DefaultSecurityParameterNameDiscoverer discoverer;

  @BeforeEach
  public void setup() {
    this.discoverer = new DefaultSecurityParameterNameDiscoverer();
  }

  @Test
  public void constructorDefault() {
    List<ParameterNameDiscoverer> discoverers = ReflectionTestUtils
            .getField(this.discoverer, "discoverers");
    assertThat(discoverers).hasSize(2);
    ParameterNameDiscoverer annotationDisc = discoverers.get(0);
    assertThat(annotationDisc).isInstanceOf(AnnotationParameterNameDiscoverer.class);
    Set<String> annotationsToUse = ReflectionTestUtils.getField(annotationDisc,
            "annotationClassesToUse");
    assertThat(annotationsToUse).containsOnly(P.class.getName());
    assertThat(discoverers.get(1).getClass()).isEqualTo(DefaultParameterNameDiscoverer.class);
  }

  @Test
  public void constructorDiscoverers() {
    this.discoverer = new DefaultSecurityParameterNameDiscoverer(List.of(new ReflectiveParameterNameDiscoverer()));
    List<ParameterNameDiscoverer> discoverers = ReflectionTestUtils.getField(this.discoverer, "discoverers");
    assertThat(discoverers).hasSize(3);
    assertThat(discoverers.get(0)).isInstanceOf(ReflectiveParameterNameDiscoverer.class);
    ParameterNameDiscoverer annotationDisc = discoverers.get(1);
    assertThat(annotationDisc).isInstanceOf(AnnotationParameterNameDiscoverer.class);
    Set<String> annotationsToUse = (Set<String>) ReflectionTestUtils.getField(annotationDisc,
            "annotationClassesToUse");
    assertThat(annotationsToUse).containsOnly(P.class.getName());
    assertThat(discoverers.get(2)).isInstanceOf(DefaultParameterNameDiscoverer.class);
  }

}
