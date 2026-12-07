import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';

export type LatticePulseKind = 'encrypt' | 'decrypt' | 'wrap' | 'error' | 'zeroize';

interface LatticeNodeMeta {
  index: number;
  label: string;
  role: string;
  baseScale: number;
}

export interface CryptoSceneController {
  triggerPulse(kind: LatticePulseKind): void;
  isReducedMotion(): boolean;
  dispose(): void;
}

const COLORS: Record<LatticePulseKind | 'idle', number> = {
  idle: 0x38bdf8,
  encrypt: 0x34d399,
  decrypt: 0x60a5fa,
  wrap: 0xa78bfa,
  error: 0xf43f5e,
  zeroize: 0xf59e0b
};

export function initCryptoLatticeScene(
  container: HTMLElement,
  tooltipEl: HTMLElement,
  hudEl: HTMLElement,
  onMotionChange?: (reduced: boolean) => void
): CryptoSceneController {
  const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  let reducedMotion = motionQuery.matches;

  const handleMotionChange = (e: MediaQueryListEvent): void => {
    reducedMotion = e.matches;
    onMotionChange?.(reducedMotion);
  };
  motionQuery.addEventListener('change', handleMotionChange);
  onMotionChange?.(reducedMotion);

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  } catch {
    container.innerHTML =
      '<div style="padding:24px;color:#94a3b8;font-family:monospace;">WebGL unavailable in this environment. Cryptographic workbench remains fully functional.</div>';
    return {
      triggerPulse: () => undefined,
      isReducedMotion: () => reducedMotion,
      dispose: () => motionQuery.removeEventListener('change', handleMotionChange)
    };
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(container.clientWidth || 640, container.clientHeight || 420);
  container.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(
    45,
    (container.clientWidth || 640) / (container.clientHeight || 420),
    0.1,
    100
  );
  camera.position.set(5.2, 3.8, 6.2);

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  controls.dampingFactor = 0.06;
  controls.minDistance = 3.5;
  controls.maxDistance = 12;
  controls.enablePan = false;

  // Lighting
  const ambient = new THREE.AmbientLight(0x94a3b8, 0.85);
  scene.add(ambient);
  const keyLight = new THREE.PointLight(0x38bdf8, 28, 30);
  keyLight.position.set(5, 6, 5);
  scene.add(keyLight);
  const rimLight = new THREE.PointLight(0x34d399, 18, 25);
  rimLight.position.set(-5, -4, -4);
  scene.add(rimLight);

  // Root assembly
  const rootGroup = new THREE.Group();
  scene.add(rootGroup);

  // Inner Cipher Core
  const coreGeo = new THREE.IcosahedronGeometry(0.75, 1);
  const coreMat = new THREE.MeshStandardMaterial({
    color: COLORS.idle,
    emissive: COLORS.idle,
    emissiveIntensity: 0.45,
    roughness: 0.25,
    metalness: 0.65,
    wireframe: false
  });
  const coreMesh = new THREE.Mesh(coreGeo, coreMat);
  rootGroup.add(coreMesh);

  // Outer Cipher Cube Cage
  const cageGeo = new THREE.BoxGeometry(2.8, 2.8, 2.8);
  const cageEdges = new THREE.EdgesGeometry(cageGeo);
  const cageMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 });
  const cageLines = new THREE.LineSegments(cageEdges, cageMat);
  rootGroup.add(cageLines);

  // 3x3x3 Lattice Key Nodes
  const latticeNodes: THREE.Mesh[] = [];
  const nodeMeta = new Map<THREE.Object3D, LatticeNodeMeta>();
  const nodeGeo = new THREE.BoxGeometry(0.24, 0.24, 0.24);
  const roles = ['DEK-SHARD', 'KEK-WRAP', 'IV-NONCE', 'GCM-TAG', 'POLY-MAC', 'AAD-BIND'];

  let idx = 0;
  const linePositions: number[] = [];
  const coords: THREE.Vector3[] = [];
  for (let x = -1; x <= 1; x++) {
    for (let y = -1; y <= 1; y++) {
      for (let z = -1; z <= 1; z++) {
        const pos = new THREE.Vector3(x * 1.15, y * 1.15, z * 1.15);
        coords.push(pos);
        const mat = new THREE.MeshStandardMaterial({
          color: 0x38bdf8,
          emissive: 0x0ea5e9,
          emissiveIntensity: 0.35,
          roughness: 0.3,
          metalness: 0.7
        });
        const mesh = new THREE.Mesh(nodeGeo, mat);
        mesh.position.copy(pos);
        rootGroup.add(mesh);
        latticeNodes.push(mesh);
        nodeMeta.set(mesh, {
          index: idx,
          label: `SLOT-${String(idx).padStart(2, '0')}`,
          role: roles[idx % roles.length],
          baseScale: idx === 13 ? 1.25 : 1.0
        });
        idx++;
      }
    }
  }

  // Connect orthogonal neighbors in the 3x3x3 lattice
  for (let i = 0; i < coords.length; i++) {
    for (let j = i + 1; j < coords.length; j++) {
      if (coords[i].distanceTo(coords[j]) < 1.25) {
        linePositions.push(coords[i].x, coords[i].y, coords[i].z, coords[j].x, coords[j].y, coords[j].z);
      }
    }
  }
  const latticeLineGeo = new THREE.BufferGeometry();
  latticeLineGeo.setAttribute('position', new THREE.Float32BufferAttribute(linePositions, 3));
  const latticeLineMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.18 });
  rootGroup.add(new THREE.LineSegments(latticeLineGeo, latticeLineMat));

  // Orbital Key Rings
  const ringGeo = new THREE.TorusGeometry(2.45, 0.022, 12, 96);
  const ringMatA = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 });
  const ringA = new THREE.Mesh(ringGeo, ringMatA);
  ringA.rotation.x = Math.PI / 3;
  rootGroup.add(ringA);

  const ringMatB = new THREE.MeshBasicMaterial({ color: 0x34d399, transparent: true, opacity: 0.35 });
  const ringB = new THREE.Mesh(ringGeo, ringMatB);
  ringB.rotation.y = Math.PI / 3;
  rootGroup.add(ringB);

  // Pulse wave sphere
  const pulseGeo = new THREE.SphereGeometry(1, 24, 24);
  const pulseMat = new THREE.MeshBasicMaterial({
    color: COLORS.encrypt,
    wireframe: true,
    transparent: true,
    opacity: 0
  });
  const pulseSphere = new THREE.Mesh(pulseGeo, pulseMat);
  rootGroup.add(pulseSphere);

  let pulseProgress = 1;
  let activeColor = COLORS.idle;
  let hoveredMesh: THREE.Mesh | null = null;

  // Raycaster for hover inspection
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2(-99, -99);

  const onPointerMove = (ev: PointerEvent): void => {
    const rect = renderer.domElement.getBoundingClientRect();
    pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;

    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(latticeNodes, false);
    if (hits.length > 0) {
      const target = hits[0].object as THREE.Mesh;
      hoveredMesh = target;
      const meta = nodeMeta.get(target);
      if (meta) {
        tooltipEl.hidden = false;
        tooltipEl.textContent = `${meta.label} · ${meta.role} · 256-bit`;
        tooltipEl.style.left = `${Math.min(ev.clientX - rect.left + 12, rect.width - 180)}px`;
        tooltipEl.style.top = `${Math.max(ev.clientY - rect.top - 28, 8)}px`;
        hudEl.textContent = `INSPECT: ${meta.label} (${meta.role})`;
      }
    } else {
      hoveredMesh = null;
      tooltipEl.hidden = true;
    }
  };

  const onPointerLeave = (): void => {
    hoveredMesh = null;
    tooltipEl.hidden = true;
  };

  renderer.domElement.addEventListener('pointermove', onPointerMove);
  renderer.domElement.addEventListener('pointerleave', onPointerLeave);

  const resizeObserver = new ResizeObserver(() => {
    const w = container.clientWidth || 640;
    const h = container.clientHeight || 420;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  });
  resizeObserver.observe(container);

  let rafId = 0;
  let lastTime = performance.now();

  const animate = (now: number): void => {
    rafId = requestAnimationFrame(animate);
    const dt = Math.min((now - lastTime) / 1000, 0.05);
    lastTime = now;

    if (!reducedMotion) {
      rootGroup.rotation.y += dt * 0.28;
      rootGroup.rotation.x = Math.sin(now * 0.0004) * 0.14;
      ringA.rotation.z += dt * 0.45;
      ringB.rotation.z -= dt * 0.35;
      coreMesh.rotation.y -= dt * 0.6;
    }

    if (pulseProgress < 1) {
      pulseProgress = Math.min(1, pulseProgress + dt * (reducedMotion ? 4.0 : 1.45));
      const scale = 0.8 + pulseProgress * 3.4;
      pulseSphere.scale.setScalar(scale);
      pulseMat.opacity = (1 - pulseProgress) * 0.42;
    } else {
      pulseMat.opacity = 0;
    }

    for (const node of latticeNodes) {
      const mat = node.material as THREE.MeshStandardMaterial;
      const meta = nodeMeta.get(node);
      const isHovered = node === hoveredMesh;
      const targetScale = isHovered ? 1.45 : (meta?.baseScale ?? 1.0);
      node.scale.lerp(new THREE.Vector3(targetScale, targetScale, targetScale), 0.2);
      mat.color.setHex(isHovered ? 0xf8fafc : activeColor);
      mat.emissive.setHex(isHovered ? 0x38bdf8 : activeColor);
      mat.emissiveIntensity = isHovered ? 0.9 : 0.32;
    }

    controls.update();
    renderer.render(scene, camera);
  };

  rafId = requestAnimationFrame(animate);

  return {
    triggerPulse(kind: LatticePulseKind): void {
      activeColor = COLORS[kind];
      coreMat.color.setHex(activeColor);
      coreMat.emissive.setHex(activeColor);
      cageMat.color.setHex(activeColor);
      pulseMat.color.setHex(activeColor);
      pulseProgress = 0;
      hudEl.textContent = `STATE: ${kind.toUpperCase()} · NODES: 27`;
    },
    isReducedMotion: () => reducedMotion,
    dispose(): void {
      cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      motionQuery.removeEventListener('change', handleMotionChange);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      controls.dispose();
      renderer.dispose();
    }
  };
}
